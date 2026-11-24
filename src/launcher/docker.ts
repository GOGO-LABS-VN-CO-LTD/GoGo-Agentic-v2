import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { launchFailure } from '../contracts/cli.ts';
import type { LaunchFailure } from '../contracts/cli.ts';
import { cliArgs, LAUNCH_MS, MAX_OUTPUT_BYTES, MAX_PROMPT_BYTES, CLI_ROUTES } from '../reasoning/routes.ts';
import type { Role } from '../reasoning/routes.ts';
import type { EffectFenceToken } from '../persistence/effects.ts';
import { PRE_TURN_AUTH_EXIT, PRE_TURN_AUTH_LABEL } from './pins.ts';
import { CLAUDE_TOKEN_MOUNT, CREDENTIAL_DIRECTORY, PROVIDER_AUTH_MOUNT, isClaudeTokenFile } from './claude-token.ts';
import { CredentialInventory } from './credential-inventory.ts';
import type { CredentialInventoryRecord } from './credential-inventory.ts';
import { exactPath } from './snapshot.ts';
import type { Turn } from './slots.ts';

type Result = { code: number | null; output: string; interrupted: boolean; stderr?: string; timedOut?: boolean };
export type DockerClient = (argv: readonly string[], options?: {
  input?: string | NodeJS.ReadableStream; signal?: AbortSignal; timeout?: number;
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
    if (typeof options.input === 'string' || options.input === undefined) child.stdin.end(options.input);
    else options.input.pipe(child.stdin);
  });
}

const imageId = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const containerId = z.string().regex(/^[a-f0-9]{64}$/);
const configuredImage = z.union([imageId, z.string().regex(/^[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64}$/)]);
export const controls = ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--cpus=1',
  '--pids-limit=64', '--ulimit=nofile=256:256', '--log-driver=none', '--pull=never'];
const entry = '/opt/agent/container-entry.ts';
const AGENT_UID = 10001;
const CREDENTIAL_VOLUME_BYTES = 1024 * 1024;
const CREDENTIAL_VOLUME_OPTIONS = `nosuid,nodev,noexec,size=${CREDENTIAL_VOLUME_BYTES}`;
const BIND_PROBE_MS = 6_000;
const BIND_PROBE_ATTEMPTS = 10;
const BIND_RETRY_MS = 500;
const DOCKER_INSPECT_MS = 5_000;
const DOCKER_CREATE_MS = 15_000;
const DOCKER_START_MS = 15_000;
const inspectSchema = z.array(z.object({
  Id: containerId, Image: imageId, Name: z.string(), Config: z.object({ Labels: z.record(z.string(), z.string()).nullable(),
    Cmd: z.array(z.string()).nullable(), User: z.string().optional(), Env: z.array(z.string()).optional() }),
  Mounts: z.array(z.object({ Type: z.string(), Source: z.string(), Destination: z.string(), Name: z.string().optional(), RW: z.boolean() })),
  State: z.object({ Running: z.boolean(), ExitCode: z.int(), OOMKilled: z.boolean() }),
  HostConfig: z.object({ ReadonlyRootfs: z.boolean(), NetworkMode: z.string(), CapDrop: z.array(z.string()).nullable(),
    CapAdd: z.array(z.string()).nullable(), SecurityOpt: z.array(z.string()).nullable(),
    Tmpfs: z.record(z.string(), z.string()).optional() }),
})).length(1);
type InspectedContainer = z.infer<typeof inspectSchema>[number];
const volumeSchema = z.array(z.object({ Name: z.string(), Driver: z.string(), Labels: z.record(z.string(), z.string()).nullable(),
  Options: z.record(z.string(), z.string()).nullable() })).length(1);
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

function regexEscape(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function dockerInspectAbsentOutput(output: string) {
  if (Buffer.byteLength(output) > MAX_OUTPUT_BYTES) return false;
  const trimmed = output.trim();
  if (trimmed === '') return true;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return Array.isArray(parsed) && parsed.length === 0;
  } catch {
    return false;
  }
}

export function dockerObjectAbsent(stderr: string | undefined, kind: 'container' | 'volume', reference: string) {
  const object = kind === 'container' ? '(?:container|object)' : 'volume';
  const name = regexEscape(reference);
  return new RegExp(`^(?:Error(?: response from daemon)?:\\s*)?(?:No such ${object}:\\s*${name}`
    + `|get\\s+${name}:\\s*no such ${object})$`, 'i').test((stderr ?? '').trim());
}

async function providerLogin(operatorHome: string, provider: Turn['provider'], claudeTokenFile?: string) {
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  const parents: { path: string; handle: Awaited<ReturnType<typeof open>> }[] = [];
  try {
    const useToken = provider === 'claude' && claudeTokenFile !== undefined;
    const file = await exactPath(useToken ? claudeTokenFile
      : join(await exactPath(operatorHome), provider === 'codex' ? '.codex/auth.json' : '.claude/.credentials.json'));
    const paths: string[] = [];
    for (let parent = dirname(file); parent !== '/'; parent = dirname(parent)) paths.unshift(parent);
    for (const path of paths) {
      const parent = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      if (!(await parent.stat()).isDirectory()) throw new Error('unsafe_provider_parent');
      parents.push({ path, handle: parent });
    }
    const before = await lstat(file);
    handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const auth = await handle.stat();
    const after = await lstat(file);
    const stableParents = (await Promise.all(parents.map(async parent => {
      const [held, current] = await Promise.all([parent.handle.stat(), lstat(parent.path)]);
      return held.isDirectory() && current.isDirectory() && held.dev === current.dev && held.ino === current.ino;
    }))).every(Boolean);
    const stable = before.isFile() && after.isFile() && before.dev === auth.dev && before.ino === auth.ino
      && after.dev === auth.dev && after.ino === auth.ino && stableParents;
    if (stable && auth.size <= CREDENTIAL_VOLUME_BYTES && (useToken ? isClaudeTokenFile(auth, process.getuid?.())
      : auth.isFile() && auth.uid !== 0 && !(auth.mode & 0o077) && auth.size > 0)) {
      await Promise.all(parents.map(parent => parent.handle.close()));
      return { handle, auth, source: useToken ? 'claude_token' as const : 'provider_login' as const,
        name: useToken ? 'provider-token' as const : 'provider-auth' as const,
        destination: useToken ? CLAUDE_TOKEN_MOUNT : PROVIDER_AUTH_MOUNT };
    }
  } catch { /* Discard credential paths and filesystem diagnostics. */ }
  await Promise.all(parents.map(parent => parent.handle.close().catch(() => {})));
  await handle?.close().catch(() => {});
  throw failed('unsafe_provider_login', undefined, 'auth');
}

export type PreparedLaunch = {
  start(token: EffectFenceToken, signal: AbortSignal): Promise<{ code: number; output: string; model: string; stderr: string; preTurnRefusal?: 'auth' }>;
  cleanup(): Promise<boolean>;
  didStart(): boolean;
};

export type CredentialReconciliation = {
  provider: Turn['provider']; slotNonce: string; tenant: string; request: string; released: boolean;
};

export class DockerLauncher {
  constructor(private readonly docker: DockerClient, private readonly config: {
    image: string; egressImage: string; operatorHome: string; daemonId: string;
    egressPrefix: string; credentialState: string; claudeTokenFile?: string;
    credentialBindings?: Readonly<Record<string, Partial<Record<Turn['provider'], {
      operatorHome: string; claudeTokenFile?: string;
    }>>>>;
  }) {
    this.inventory = new CredentialInventory(config.credentialState);
  }

  readonly inventory: CredentialInventory;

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
    const json = successful(await this.docker(['container', 'inspect', reference], { timeout: DOCKER_INSPECT_MS }));
    return inspectSchema.parse(JSON.parse(json))[0]!;
  }

  async #containerAbsent(reference: string) {
    await this.#daemon();
    const filter = containerId.safeParse(reference).success ? `id=${reference}` : `name=^/?${reference}$`;
    const result = await this.docker(['container', 'ls', '-aq', '--no-trunc', '--filter', filter],
      { timeout: DOCKER_INSPECT_MS });
    return !result.interrupted && !result.timedOut && successful(result) === '';
  }

  async #findContainer(reference: string) {
    const result = await this.docker(['container', 'ls', '-aq', '--no-trunc', '--filter', `name=^/?${reference}$`]);
    if (result.code !== 0 || result.interrupted || result.timedOut) return undefined;
    const matches = result.output.trim() ? result.output.trim().split('\n') : [];
    if (!matches.length) return null;
    return matches.length === 1 ? containerId.safeParse(matches[0]).data : undefined;
  }

  async #optionalContainer(reference: string) {
    const result = await this.docker(['container', 'inspect', reference], { timeout: DOCKER_INSPECT_MS });
    if (result.code !== 0 || result.interrupted || result.timedOut) {
      if (result.code !== null && result.code !== 0 && !result.interrupted && !result.timedOut
          && dockerInspectAbsentOutput(result.output) && dockerObjectAbsent(result.stderr, 'container', reference)
          && await this.#containerAbsent(reference)) return null;
      return undefined;
    }
    try { return inspectSchema.parse(JSON.parse(result.output))[0]!; } catch { return undefined; }
  }

  async #removeContainer(id: string, name: string) {
    await this.#daemon();
    successful(await this.docker(['container', 'rm', '--force', id], { timeout: DOCKER_START_MS }));
    await this.#daemon();
    return this.#containerAbsent(name);
  }

  async #volume(reference: string) {
    await this.#daemon();
    const result = await this.docker(['volume', 'inspect', reference], { timeout: DOCKER_INSPECT_MS });
    if (result.code === 0 && !result.interrupted && !result.timedOut) {
      try { return volumeSchema.parse(JSON.parse(result.output))[0]!; }
      catch { throw failed('credential_volume_state_unknown', result, 'identity_unverified'); }
    }
    if (result.code !== null && result.code !== 0 && !result.interrupted && !result.timedOut
        && dockerInspectAbsentOutput(result.output)
        && dockerObjectAbsent(result.stderr, 'volume', reference)) {
      await this.#daemon();
      const listed = await this.docker(['volume', 'ls', '-q', '--filter', `name=^${reference}$`], { timeout: DOCKER_INSPECT_MS });
      if (listed.code === 0 && !listed.interrupted && !listed.timedOut && listed.output.trim() === '') return null;
    }
    throw failed('credential_volume_state_unknown', result, 'identity_unverified');
  }

  async #reconcileContainer(record: CredentialInventoryRecord, kind: 'agent' | 'helper' | 'holder') {
    const name = kind === 'agent' ? `v2-node-${record.slotNonce}`
      : kind === 'helper' ? record.helperName : record.holderName;
    const recordedId = kind === 'agent' ? record.agentId : kind === 'helper' ? record.helperId : record.holderId;
    const found = await this.#findContainer(name);
    if (found === undefined) return false;
    if (found === null) {
      if (!recordedId) return !record.dispatched[kind];
      return await this.#optionalContainer(recordedId) === null;
    }
    if (recordedId && recordedId !== found) return false;
    const observed = await this.#inspect(found).catch(() => null);
    const mounts = observed?.Mounts ?? [];
    const credentialMount = mounts.filter(candidate => candidate.Name === record.volumeName
      && candidate.Destination === CREDENTIAL_DIRECTORY);
    const base = observed?.Name === '/' + name && observed.Image === record.imageId
      && observed.Config.Labels?.['gogo.v2.turn'] === record.slotNonce
      && observed.Config.Labels?.['gogo.v2.attempt'] === record.attemptId
      && credentialMount.length === 1;
    const isolated = observed?.HostConfig.ReadonlyRootfs && observed.HostConfig.NetworkMode === 'none'
      && JSON.stringify(observed.HostConfig.CapDrop) === JSON.stringify(['ALL'])
      && observed.HostConfig.SecurityOpt?.includes('no-new-privileges:true');
    const owned = kind === 'helper'
      ? base && observed?.Config.User === '0:0' && credentialMount[0]?.RW === true
        && JSON.stringify(observed.Config.Cmd) === JSON.stringify(['--disable-warning=ExperimentalWarning',
          '--experimental-strip-types', entry, 'credential-write', record.source === 'claude_token' ? 'provider-token' : 'provider-auth'])
        && isolated
        && JSON.stringify(observed.HostConfig.CapAdd) === JSON.stringify(['CHOWN'])
      : base && observed?.Config.User === `${AGENT_UID}:${AGENT_UID}` && credentialMount[0]?.RW === false
        && (kind !== 'agent' || JSON.stringify(observed.Config.Cmd) === JSON.stringify(record.agentCommand))
        && isolated && !observed.HostConfig.CapAdd?.length;
    return Boolean(owned) && this.#removeContainer(found, name);
  }

  async reconcile(): Promise<CredentialReconciliation[]> {
    const records = this.inventory.records();
    if (!records.length) return [];
    await this.#daemon();
    const outcomes: CredentialReconciliation[] = [];
    for (let record of records) {
      const outcome = (released: boolean) => outcomes.push({ provider: record.provider, slotNonce: record.slotNonce,
        tenant: record.tenant, request: record.request, released });
      const update = (change: Partial<CredentialInventoryRecord>) => {
        record = this.inventory.write({ ...record, ...change, revision: record.revision + 1, updatedAt: new Date().toISOString() });
      };
      const quarantine = () => {
        if (record.phase !== 'quarantined') update({ phase: 'quarantined' });
        outcome(false);
      };
      if (record.phase === 'released') {
        outcome(true);
        continue;
      }
      if (record.daemonId !== this.config.daemonId) {
        quarantine();
        continue;
      }
      let verified = { ...record.verifiedRemoval };
      let safe = true;
      for (const kind of ['agent', 'helper', 'holder'] as const) {
        if (verified[kind]) continue;
        if (!await this.#reconcileContainer(record, kind).catch(() => false)) {
          safe = false;
          break;
        }
        verified = { ...verified, [kind]: true };
        update({ verifiedRemoval: verified });
      }
      if (!safe) {
        quarantine();
        continue;
      }
      if (!verified.volume) {
        const volume = await this.#volume(record.volumeName).catch(() => undefined);
        if (volume === undefined) {
          quarantine();
          continue;
        }
        if (!volume && record.dispatched.volume && !record.dispatched.holder) {
          quarantine();
          continue;
        }
        if (volume && !record.dispatched.volume) {
          quarantine();
          continue;
        }
        if (volume) {
          const owned = volume.Name === record.volumeName && volume.Driver === 'local'
            && volume.Labels?.['gogo.v2.turn'] === record.slotNonce
            && volume.Labels?.['gogo.v2.attempt'] === record.attemptId
            && volume.Options?.type === 'tmpfs' && volume.Options.device === 'tmpfs'
            && volume.Options.o === CREDENTIAL_VOLUME_OPTIONS;
          await this.#daemon();
          const removed = owned && await this.docker(['volume', 'rm', record.volumeName], { timeout: DOCKER_START_MS });
          await this.#daemon();
          const absent = removed && removed.code === 0 && !removed.interrupted && !removed.timedOut
            && await this.#volume(record.volumeName).then(value => value === null, () => false);
          if (!absent) {
            quarantine();
            continue;
          }
        }
        verified = { ...verified, volume: true };
        update({ verifiedRemoval: verified });
      }
      update({ phase: 'released' });
      outcome(true);
    }
    return outcomes;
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
    const configuredBinding = this.config.credentialBindings?.[turn.tenant]?.[provider];
    if (this.config.credentialBindings && !configuredBinding) throw failed('credential_tenant_binding_required', undefined, 'auth');
    if (!this.config.credentialBindings) this.inventory.bindTenant(provider, turn.tenant);
    const login = await providerLogin(configuredBinding?.operatorHome ?? this.config.operatorHome, provider,
      configuredBinding?.claudeTokenFile ?? this.config.claudeTokenFile);
    const binds = ['--mount', `type=bind,src=${tree},dst=/repo,readonly`];
    const verify = async () => {
      await this.#daemon(signal);
      const [image, proxyImage, proxy] = await Promise.all([this.#image(this.config.image), this.#image(this.config.egressImage),
        this.#inspect(sidecar)]);
      if (proxy.Image !== proxyImage || !proxy.State.Running || proxy.Config.Labels?.['gogo.v2.egress'] !== provider
          || proxy.Config.Cmd?.join(' ') !== 'proxy ' + provider || proxy.Mounts.length !== 1
          || !proxy.Mounts.some(mount => mount.Type === 'volume' && mount.Destination === '/run/egress'
            && mount.Name === sidecar && mount.RW)) {
        throw failed('unverified_provider_egress', undefined, 'egress');
      }
      successful(await this.docker(['exec', proxy.Id, 'node', '--experimental-strip-types', entry, 'probe'],
        signal ? { signal } : undefined));
      await this.#probeBinds(image, binds, signal);
      return image;
    };
    const image = await verify().catch(async error => {
      await login.handle.close().catch(() => {});
      throw error;
    });
    const scratch = `rw,nosuid,nodev,noexec,uid=${AGENT_UID},gid=${AGENT_UID},mode=0700,size=256m`;
    const temp = 'rw,nosuid,nodev,noexec,size=16m';
    const command = [provider, ...cliArgs(role)];
    const agentMountsVerified = (observed: InspectedContainer) => {
      const required = observed.Mounts.some(mount => mount.Type === 'volume' && mount.Name === volumeName
        && mount.Destination === CREDENTIAL_DIRECTORY && !mount.RW)
        && observed.Mounts.some(mount => mount.Type === 'volume' && mount.Name === sidecar
          && mount.Destination === '/run/egress' && !mount.RW)
        && observed.Mounts.some(mount => mount.Type === 'bind' && mount.Source === tree
          && mount.Destination === '/repo' && !mount.RW);
      const allowed = observed.Mounts.every(mount => mount.Destination === '/repo' || mount.Destination === '/run/egress'
        || mount.Destination === CREDENTIAL_DIRECTORY
        || (mount.Type === 'tmpfs' && mount.RW && (mount.Destination === '/scratch' || mount.Destination === '/tmp')));
      const destinations = new Set(observed.Mounts.map(mount => mount.Destination));
      const tmpfs = observed.HostConfig.Tmpfs;
      return required && allowed && destinations.size === observed.Mounts.length && tmpfs?.['/scratch'] === scratch
        && tmpfs['/tmp'] === temp && Object.keys(tmpfs).length === 2;
    };
    const argv = ['create', '--interactive', '--name', name, '--label', `gogo.v2.turn=${turn.nonce}`,
      ...controls, '--memory=512m', '--network=none', '--user', `${AGENT_UID}:${AGENT_UID}`, '--workdir=/repo',
      '--tmpfs', `/scratch:${scratch}`, '--tmpfs', `/tmp:${temp}`,
      ...binds,
      '--mount', `type=volume,src=${sidecar},dst=/run/egress,readonly,volume-nocopy`,
      image, ...command];
    let invoked = false;
    let started = false;
    let identity: string | undefined;
    let identityVerified = false;
    let clean = false;
    let uncertain = false;
    let agentAbsenceProven = false;
    let sourceClosed = false;
    let delivery: CredentialInventoryRecord | undefined;
    const volumeName = `v2-login-${turn.nonce}`;
    const holderName = `v2-login-holder-${turn.nonce}`;
    const helperName = `v2-login-helper-${turn.nonce}`;
    const update = (change: Partial<CredentialInventoryRecord>) => {
      if (!delivery) throw new Error('credential_inventory_missing');
      delivery = this.inventory.write({ ...delivery, ...change, revision: delivery.revision + 1, updatedAt: new Date().toISOString() });
    };
    const closeSource = async () => {
      if (sourceClosed) return;
      sourceClosed = true;
      await login.handle.close().catch(() => {});
    };
    const provision = async (token: EffectFenceToken, signal: AbortSignal) => {
      delivery = this.inventory.write({ version: 1, revision: 0, slotNonce: turn.nonce, attemptId: token.attemptId,
        leaseId: token.leaseId, leaseEpoch: token.leaseEpoch, tenant: turn.tenant, request: turn.request,
        daemonId: this.config.daemonId, provider, source: login.source, sourceBytes: login.auth.size, imageId: image,
        volumeName, holderName, helperName, holderId: null, helperId: null, agentId: null, agentCommand: command, phase: 'intent',
        dispatched: { volume: false, holder: false, helper: false, agent: false },
        verifiedRemoval: { agent: false, helper: false, holder: false, volume: false }, updatedAt: new Date().toISOString() }, true);
      if (await this.#volume(volumeName)) throw failed('credential_volume_exists', undefined, 'identity_unverified');
      const labels = ['--label', `gogo.v2.turn=${turn.nonce}`, '--label', `gogo.v2.attempt=${token.attemptId}`];
      update({ phase: 'volume_create_dispatched', dispatched: { ...delivery.dispatched, volume: true } });
      await this.#daemon(signal);
      const created = await this.docker(['volume', 'create', '--driver', 'local', '--opt', 'type=tmpfs', '--opt', 'device=tmpfs',
        '--opt', `o=${CREDENTIAL_VOLUME_OPTIONS}`, ...labels, volumeName], { signal, timeout: DOCKER_CREATE_MS });
      if (successful(created) !== volumeName) throw failed('credential_volume_create_failed', created);
      const volume = await this.#volume(volumeName);
      if (!volume || volume.Name !== volumeName || volume.Driver !== 'local'
          || volume.Labels?.['gogo.v2.turn'] !== turn.nonce || volume.Labels?.['gogo.v2.attempt'] !== token.attemptId
          || volume.Options?.type !== 'tmpfs' || volume.Options.device !== 'tmpfs' || volume.Options.o !== CREDENTIAL_VOLUME_OPTIONS) {
        throw failed('credential_volume_unverified', undefined, 'identity_unverified');
      }
      update({ phase: 'volume_created' });
      const runtime = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', entry];
      update({ phase: 'holder_create_dispatched', dispatched: { ...delivery.dispatched, holder: true } });
      const holderResult = await this.docker(['run', '--detach', '--name', holderName, ...labels, ...controls,
        '--network=none', '--user', `${AGENT_UID}:${AGENT_UID}`,
        '--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},readonly,volume-nocopy`,
        '--entrypoint', 'node', image, ...runtime.slice(1), 'credential-hold'], { signal, timeout: DOCKER_START_MS });
      const holderId = containerId.parse(successful(holderResult));
      const holder = await this.#inspect(holderId);
      if (holder.Image !== image || holder.Name !== '/' + holderName || !holder.State.Running
          || holder.Config.Labels?.['gogo.v2.turn'] !== turn.nonce || holder.Config.Labels?.['gogo.v2.attempt'] !== token.attemptId
          || holder.Config.User !== `${AGENT_UID}:${AGENT_UID}`
          || JSON.stringify(holder.Config.Cmd) !== JSON.stringify([...runtime.slice(1), 'credential-hold'])
          || holder.Mounts.length !== 1 || !holder.Mounts.some(mount => mount.Type === 'volume'
            && mount.Name === volumeName && mount.Destination === CREDENTIAL_DIRECTORY && !mount.RW)
          || !holder.HostConfig.ReadonlyRootfs || holder.HostConfig.NetworkMode !== 'none'
          || JSON.stringify(holder.HostConfig.CapDrop) !== JSON.stringify(['ALL']) || holder.HostConfig.CapAdd?.length
          || !holder.HostConfig.SecurityOpt?.includes('no-new-privileges:true')) {
        throw failed('credential_holder_unverified', undefined, 'identity_unverified');
      }
      update({ holderId, phase: 'holder_started' });
      update({ phase: 'helper_create_dispatched', dispatched: { ...delivery.dispatched, helper: true } });
      await this.#daemon(signal);
      const helperCreate = await this.docker(['create', '--interactive', '--name', helperName, ...labels, ...controls,
        '--network=none', '--user', '0:0', '--cap-add=CHOWN',
        '--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},volume-nocopy`,
        '--entrypoint', 'node', image, ...runtime.slice(1), 'credential-write', login.name],
      { signal, timeout: DOCKER_CREATE_MS });
      const helperId = containerId.parse(successful(helperCreate));
      update({ helperId, phase: 'helper_created' });
      const helper = await this.#inspect(helperId);
      const helperChecks = [helper.Image === image, !helper.State.Running,
        helper.Config.Labels?.['gogo.v2.turn'] === turn.nonce, helper.Config.Labels?.['gogo.v2.attempt'] === token.attemptId,
        helper.Config.User === '0:0',
        JSON.stringify(helper.Config.Cmd) === JSON.stringify([...runtime.slice(1), 'credential-write', login.name]),
        helper.Mounts.length === 1, helper.Mounts.some(mount => mount.Type === 'volume'
          && mount.Name === volumeName && mount.Destination === CREDENTIAL_DIRECTORY && mount.RW),
        helper.HostConfig.ReadonlyRootfs, helper.HostConfig.NetworkMode === 'none',
        JSON.stringify(helper.HostConfig.CapDrop) === JSON.stringify(['ALL']),
        JSON.stringify(helper.HostConfig.CapAdd) === JSON.stringify(['CHOWN']),
        helper.HostConfig.SecurityOpt?.includes('no-new-privileges:true')];
      if (helperChecks.some(check => !check)) throw failed('credential_helper_unverified', undefined, 'identity_unverified');
      const sourceBefore = await login.handle.stat();
      if (sourceBefore.dev !== login.auth.dev || sourceBefore.ino !== login.auth.ino || sourceBefore.size !== login.auth.size) {
        throw failed('provider_login_changed', undefined, 'auth');
      }
      const source = login.handle.createReadStream({ autoClose: false, start: 0, end: login.auth.size - 1 });
      update({ phase: 'helper_start_dispatched' });
      await this.#daemon(signal);
      const helperResult = await this.docker(['start', '--attach', '--interactive', helperId],
        { input: source, signal, timeout: DOCKER_START_MS });
      const sourceAfter = await login.handle.stat();
      await closeSource();
      if (source.bytesRead !== login.auth.size || sourceAfter.dev !== login.auth.dev || sourceAfter.ino !== login.auth.ino
          || sourceAfter.size !== login.auth.size) throw failed('provider_login_changed', undefined, 'auth');
      if (helperResult.code !== 0 || helperResult.interrupted || helperResult.output !== '') {
        throw failed('credential_helper_failed', { ...helperResult, stderr: '' });
      }
      const completedHelper = await this.#inspect(helperId);
      if (completedHelper.State.Running || completedHelper.State.ExitCode !== 0) {
        throw failed('credential_helper_unverified', undefined, 'identity_unverified');
      }
      update({ phase: 'credential_written' });
      if (!await this.#removeContainer(helperId, helperName)) throw failed('credential_helper_removal_unverified');
      update({ phase: 'helper_removed', verifiedRemoval: { ...delivery.verifiedRemoval, helper: true } });
    };
    const confirmRemoval = async (id: string) => this.#removeContainer(id, name);
    return {
      start: async (token, signal) => {
        if (invoked) throw new Error('agent_already_started');
        signal.throwIfAborted();
        invoked = true;
        started = true;
        try { await provision(token, signal); }
        catch (error) { await closeSource(); throw error; }
        const args = [...argv.slice(0, 6), '--label', `gogo.v2.attempt=${token.attemptId}`, ...argv.slice(6)];
        const volumeMount = ['--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},readonly,volume-nocopy`];
        args.splice(args.indexOf(image), 0, ...volumeMount);
        const create = async () => {
          signal.throwIfAborted();
          agentAbsenceProven = false;
          update({ phase: 'agent_create_dispatched', dispatched: { ...delivery!.dispatched, agent: true } });
          await this.#daemon(signal);
          return this.docker(args, { signal, timeout: DOCKER_CREATE_MS });
        };
        return (async () => {
          let result = await create();
          // Only a daemon create rejection plus an empty lookup can rule out a late create.
          if (mountRejected(result) && await this.#noTurnContainer(name, signal)) {
            agentAbsenceProven = true;
            try {
              await delay(BIND_RETRY_MS, undefined, { signal });
              signal.throwIfAborted();
            } catch (error) {
              throw error;
            }
            result = await create();
            if (mountRejected(result) && await this.#noTurnContainer(name, signal)) {
              agentAbsenceProven = true;
              throw new PreStartLauncherError('docker_mount_rejected', launchFailure(result.code, result.stderr, 'cli_error'));
            }
          }
          if (result.interrupted || result.code === null || [125, 126, 127].includes(result.code)) {
            uncertain = true;
            throw failed('docker_client_lost', result);
          }
          identity = containerId.parse(successful(result));
          update({ agentId: identity, phase: 'agent_created' });
          await this.#daemon(signal);
          let observed = await this.#inspect(identity);
          if (!observed || observed.Name !== '/' + name || observed.Image !== image
              || observed.Config.Labels?.['gogo.v2.turn'] !== turn.nonce
              || observed.Config.Labels?.['gogo.v2.attempt'] !== token.attemptId
              || JSON.stringify(observed.Config.Cmd) !== JSON.stringify(command)
              || observed.Config.User !== `${AGENT_UID}:${AGENT_UID}`
              || !agentMountsVerified(observed)
              || !observed.HostConfig.ReadonlyRootfs || observed.HostConfig.NetworkMode !== 'none'
              || JSON.stringify(observed.HostConfig.CapDrop) !== JSON.stringify(['ALL']) || observed.HostConfig.CapAdd?.length
              || !observed.HostConfig.SecurityOpt?.includes('no-new-privileges:true')
              || observed.State.Running) {
            uncertain = true;
            throw failed('unverified_container_identity', result, 'identity_unverified');
          }
          identityVerified = true;
          update({ phase: 'agent_start_dispatched' });
          await this.#daemon(signal);
          result = await this.docker(['start', '--attach', '--interactive', identity], { input: prompt, signal, timeout: LAUNCH_MS });
          if (result.interrupted || result.code === null || [125, 126, 127].includes(result.code)) {
            uncertain = true;
            throw failed('docker_client_lost', result);
          }
          await this.#daemon();
          observed = await this.#inspect(identity);
          if (observed.State.Running || observed.State.ExitCode !== result.code) {
            uncertain = true;
            throw failed('unverified_container_identity', result, 'identity_unverified');
          }
          update({ phase: 'agent_started' });
          clean = await confirmRemoval(identity);
          if (observed.State.OOMKilled || result.code >= 124) {
            uncertain = true;
            throw failed('agent_watchdog_or_removal', result);
          }
          if (!clean) throw failed('agent_watchdog_or_removal', result);
          update({ phase: 'agent_removed', verifiedRemoval: { ...delivery!.verifiedRemoval, agent: true } });
          return { code: result.code, output: result.output, model: CLI_ROUTES[role].model, stderr: result.stderr ?? '',
            ...(observed.Config.Labels?.[PRE_TURN_AUTH_LABEL] === 'v1' && result.code === PRE_TURN_AUTH_EXIT
              && result.output === '' && { preTurnRefusal: 'auth' as const }) };
        })();
      },
      didStart: () => started,
      cleanup: async () => {
        await closeSource();
        if (!started) return true;
        const quarantine = () => {
          if (delivery && delivery.phase !== 'released' && delivery.phase !== 'quarantined') update({ phase: 'quarantined' });
          return false;
        };
        if (!delivery) return false;
        const preserveQuarantine = uncertain && identity !== undefined && !identityVerified;
        if (uncertain && !identity) {
          const found = await this.#findContainer(name);
          if (!found) return quarantine();
          const observed = await this.#inspect(found).catch(() => null);
          if (!observed || observed.Name !== '/' + name || observed.Image !== image
              || observed.Config.Labels?.['gogo.v2.turn'] !== turn.nonce
              || observed.Config.Labels?.['gogo.v2.attempt'] !== delivery.attemptId
              || JSON.stringify(observed.Config.Cmd) !== JSON.stringify(command)
              || observed.Config.User !== `${AGENT_UID}:${AGENT_UID}`
              || !agentMountsVerified(observed)
              || !observed.HostConfig.ReadonlyRootfs || observed.HostConfig.NetworkMode !== 'none'
              || JSON.stringify(observed.HostConfig.CapDrop) !== JSON.stringify(['ALL'])
              || observed.HostConfig.CapAdd?.length
              || !observed.HostConfig.SecurityOpt?.includes('no-new-privileges:true')) return quarantine();
          identity = observed.Id;
          update({ agentId: identity, phase: 'agent_started' });
        }
        if (!clean && identity) clean = await confirmRemoval(identity);
        if (!clean && identity) return quarantine();
        if (uncertain && !identity) return false;
        if (identity && !delivery.verifiedRemoval.agent) {
          update({ phase: 'agent_removed', verifiedRemoval: { ...delivery.verifiedRemoval, agent: true } });
        } else if (!identity && !delivery.verifiedRemoval.agent && (!delivery.dispatched.agent || agentAbsenceProven)) {
          update({ verifiedRemoval: { ...delivery.verifiedRemoval, agent: true } });
        } else if (!identity && !delivery.verifiedRemoval.agent) {
          return quarantine();
        }
        for (const kind of ['helper', 'holder'] as const) {
          if (delivery.verifiedRemoval[kind]) continue;
          if (!await this.#reconcileContainer(delivery, kind).catch(() => false)) return quarantine();
          update({ ...(kind === 'holder' ? { phase: 'holder_removed' as const } : {}),
            verifiedRemoval: { ...delivery.verifiedRemoval, [kind]: true } });
        }
        const currentVolume = await this.#volume(volumeName);
        if (currentVolume && !delivery.dispatched.volume) return quarantine();
        if (currentVolume && (currentVolume.Driver !== 'local'
            || currentVolume.Labels?.['gogo.v2.turn'] !== turn.nonce
            || currentVolume.Labels?.['gogo.v2.attempt'] !== delivery.attemptId
            || currentVolume.Options?.type !== 'tmpfs' || currentVolume.Options.device !== 'tmpfs'
            || currentVolume.Options.o !== CREDENTIAL_VOLUME_OPTIONS)) return quarantine();
        if (currentVolume) {
          await this.#daemon();
          const removed = await this.docker(['volume', 'rm', volumeName], { timeout: DOCKER_START_MS });
          if (removed.code !== 0 || removed.interrupted || removed.timedOut) return quarantine();
          await this.#daemon();
        }
        if (await this.#volume(volumeName)) return quarantine();
        update({ phase: 'volume_removed', verifiedRemoval: { ...delivery.verifiedRemoval, volume: true } });
        if (preserveQuarantine) return quarantine();
        update({ phase: 'released' });
        return true;
      },
    };
  }
}

export function egressArguments(name: string, provider: 'codex' | 'claude', image: string) {
  if (!/^[a-z][a-z0-9-]{2,40}-(codex|claude)$/.test(name) || !name.endsWith('-' + provider)) throw new Error('invalid_egress_name');
  return ['run', '--detach', '--name', name, ...controls, '--memory=512m', '--label', `gogo.v2.egress=${provider}`,
    '--mount', `type=volume,src=${name},dst=/run/egress`, configuredImage.parse(image), 'proxy', provider];
}
