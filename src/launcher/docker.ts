import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { launchFailure } from '../contracts/cli.ts';
import type { LaunchFailure } from '../contracts/cli.ts';
import { cliArgs, LAUNCH_MS, MAX_OUTPUT_BYTES, MAX_PROMPT_BYTES, CLI_ROUTES, type RouteSelection } from '../reasoning/routes.ts';
import type { Role } from '../reasoning/routes.ts';
import type { EffectFenceToken } from '../persistence/effects.ts';
import { CUSTODY_CANARY_ENV, CUSTODY_CANARY_MAX_MS, CUSTODY_CANARY_PROTOCOL, CUSTODY_CANARY_READY,
  PRE_TURN_AUTH_EXIT, PRE_TURN_AUTH_LABEL } from './pins.ts';
import { CLAUDE_TOKEN_MOUNT, CREDENTIAL_DIRECTORY, PROVIDER_AUTH_MOUNT, isClaudeTokenFile, isCustodyCanaryMarker,
  requirePilotClaudePath } from './claude-token.ts';
import { CredentialInventory } from './credential-inventory.ts';
import type { CredentialInventoryRecord } from './credential-inventory.ts';
import { requireHomeCustody } from './g5-home-custody.ts';
import { exactPath } from './snapshot.ts';
import type { Turn } from './slots.ts';

type Result = { code: number | null; output: string; interrupted: boolean; stderr?: string; timedOut?: boolean };
export type DockerClient = (argv: readonly string[], options?: {
  input?: string | Buffer | NodeJS.ReadableStream; signal?: AbortSignal; timeout?: number; onStdout?: (chunk: Buffer) => void;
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
      if (!interrupted) {
        chunks.push(chunk);
        options.onStdout?.(chunk);
      }
    });
    child.once('close', code => {
      signal.removeEventListener('abort', stop);
      resolve({ code, interrupted, stderr: Buffer.concat(stderr).toString('utf8'),
        timedOut: timer.aborted || (signal.reason instanceof Error && signal.reason.message === 'effect_invoke_timeout'),
        output: Buffer.concat(chunks).toString('utf8') });
    });
    if (typeof options.input === 'string' || options.input === undefined || Buffer.isBuffer(options.input)) {
      child.stdin.end(options.input);
    } else options.input.pipe(child.stdin);
  });
}

const imageId = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const containerId = z.string().regex(/^[a-f0-9]{64}$/);
const configuredImage = z.union([imageId, z.string().regex(/^[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64}$/)]);
export const controls = ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--cpus=1',
  '--pids-limit=64', '--ulimit=nofile=256:256', '--log-driver=none', '--pull=never'];
const entry = '/opt/agent/container-entry.ts';
const agentEntrypointCommand = ['/sbin/tini', '--', 'node', '--disable-warning=ExperimentalWarning',
  '--experimental-strip-types', entry, 'agent'];
const AGENT_UID = 10001;
const CPU_NANOS = 1_000_000_000;
const PIDS_LIMIT = 64;
const NOFILE_LIMIT = 256;
const AGENT_MEMORY_BYTES = 512 * 1024 * 1024;
const CREDENTIAL_VOLUME_BYTES = 1024 * 1024;
const CREDENTIAL_VOLUME_OPTIONS = `nosuid,nodev,noexec,size=${CREDENTIAL_VOLUME_BYTES}`;
const BIND_PROBE_MS = 6_000;
const BIND_PROBE_ATTEMPTS = 10;
const BIND_RETRY_MS = 500;
const DOCKER_INSPECT_MS = 5_000;
const DOCKER_CREATE_MS = 15_000;
const DOCKER_START_MS = 15_000;
const imageInspectSchema = z.array(z.object({ Id: imageId,
  Config: z.object({ Entrypoint: z.array(z.string()).nullable() }) })).length(1);
const hostMountSchema = z.object({
  Type: z.string(), Source: z.string().optional(), Target: z.string(), ReadOnly: z.boolean().optional(),
  TmpfsOptions: z.object({ SizeBytes: z.int().nonnegative().optional(), Mode: z.int().nonnegative().optional(),
    Options: z.array(z.array(z.string()).min(1).max(2)).optional() }).nullable().optional(),
});
const inspectSchema = z.array(z.object({
  Id: containerId, Image: imageId, Name: z.string(), Config: z.object({ WorkingDir: z.string().optional(), Labels: z.record(z.string(), z.string()).nullable(),
    Cmd: z.array(z.string()).nullable(), Entrypoint: z.array(z.string()).nullable(), User: z.string().optional(),
    Env: z.array(z.string()).optional() }),
  Mounts: z.array(z.object({ Type: z.string(), Source: z.string(), Destination: z.string(), Name: z.string().optional(),
    Driver: z.string().optional(), Mode: z.string().optional(), RW: z.boolean(), Propagation: z.string().optional() })),
  State: z.object({ Running: z.boolean(), ExitCode: z.int(), OOMKilled: z.boolean() }),
  HostConfig: z.object({ ReadonlyRootfs: z.boolean(), NetworkMode: z.string(), CapDrop: z.array(z.string()).nullable(),
    CapAdd: z.array(z.string()).nullable(), SecurityOpt: z.array(z.string()).nullable(),
    Tmpfs: z.record(z.string(), z.string()).optional(), Mounts: z.array(hostMountSchema).optional(),
    Memory: z.int(), NanoCpus: z.int(), PidsLimit: z.int().nullable(),
    Ulimits: z.array(z.object({ Name: z.string(), Soft: z.int(), Hard: z.int() })).nullable() }),
})).length(1);
type InspectedContainer = z.infer<typeof inspectSchema>[number];
const volumeSchema = z.array(z.object({ Name: z.string(), Driver: z.string(), Labels: z.record(z.string(), z.string()).nullable(),
  Mountpoint: z.string(), Options: z.record(z.string(), z.string()).nullable() })).length(1);
type InspectedVolume = z.infer<typeof volumeSchema>[number];

type InspectMismatch = { field: string; observed: string; expected: string };

function exactStrings(observed: readonly string[] | null, expected: readonly string[]) {
  return observed !== null && observed.length === expected.length && observed.every((value, index) => value === expected[index]);
}

type PilotCriticMode = 'provider' | 'canary';

function matchesCriticMode(env: readonly string[] | undefined, mode: PilotCriticMode) {
  const bindings = env?.filter(value => value === CUSTODY_CANARY_ENV || value.startsWith(CUSTODY_CANARY_ENV + '='));
  return bindings !== undefined && exactStrings(bindings, mode === 'canary' ? [CUSTODY_CANARY_ENV + '=canary'] : []);
}

function normalizedCapability(value: string) {
  const upper = value.toUpperCase();
  return upper === 'ALL' || upper === 'CAP_ALL' ? 'ALL' : upper.replace(/^CAP_/, '');
}

function exactCapabilities(observed: readonly string[] | null, expected: readonly string[]) {
  return observed !== null && observed.length === expected.length
    && observed.every((value, index) => normalizedCapability(value) === normalizedCapability(expected[index]!));
}

function noCapabilities(observed: readonly string[] | null) {
  return observed === null || observed.length === 0;
}

function exactNoNewPrivileges(observed: readonly string[] | null) {
  return observed?.length === 1 && /^no-new-privileges(?:(?::|=)true)?$/i.test(observed[0]!);
}

function commaOptions(value: string | undefined) {
  if (value === undefined || value === '') return [];
  const options = value.split(',').map(option => option.trim().toLowerCase());
  return options.every(Boolean) && new Set(options).size === options.length ? options.sort() : null;
}

function exactCommaOptions(observed: string | undefined, expected: string) {
  const actual = commaOptions(observed);
  const wanted = commaOptions(expected);
  return actual !== null && wanted !== null && exactStrings(actual, wanted);
}

function safeCapabilitySummary(observed: readonly string[] | null) {
  if (observed === null) return 'null';
  return '[' + observed.map(value => /^(?:CAP_)?[A-Z0-9_]{1,40}$/i.test(value) ? value.toUpperCase() : 'other').join(',') + ']';
}

function safeSecuritySummary(observed: readonly string[] | null) {
  if (observed === null) return 'null';
  return '[' + observed.map(value => /^no-new-privileges(?:(?::|=)(?:true|false))?$/i.test(value)
    ? value.toLowerCase() : 'other').join(',') + ']';
}

function addMismatch(mismatches: InspectMismatch[], matches: boolean, field: string, observed: string, expected: string) {
  if (!matches) mismatches.push({ field, observed, expected });
}

function mismatchMessage(message: string, mismatches: readonly InspectMismatch[]) {
  const detail = mismatches.slice(0, 16).map(({ field, observed, expected }) =>
    `${field} observed=${observed} expected=${expected}`).join('|');
  return `${message}:inspect_mismatch:${detail || 'unknown'}`;
}

function schemaMismatchMessage(message: string, error: unknown) {
  const fields = error instanceof z.ZodError
    ? error.issues.slice(0, 16).map(issue => `${issue.path.join('.') || 'root'}:${issue.code}`).join('|')
    : 'unknown';
  return `${message}:inspect_schema_mismatch:${fields}`;
}

function exactResourceControls(observed: InspectedContainer, memory: number, mismatches?: InspectMismatch[]) {
  const target = mismatches ?? [];
  addMismatch(target, observed.HostConfig.Memory === memory, 'HostConfig.Memory', String(observed.HostConfig.Memory), String(memory));
  addMismatch(target, observed.HostConfig.NanoCpus === CPU_NANOS, 'HostConfig.NanoCpus',
    String(observed.HostConfig.NanoCpus), String(CPU_NANOS));
  addMismatch(target, observed.HostConfig.PidsLimit === PIDS_LIMIT, 'HostConfig.PidsLimit',
    String(observed.HostConfig.PidsLimit), String(PIDS_LIMIT));
  const ulimits = observed.HostConfig.Ulimits;
  const exactUlimit = ulimits?.length === 1 && ulimits[0]?.Name === 'nofile'
    && ulimits[0].Soft === NOFILE_LIMIT && ulimits[0].Hard === NOFILE_LIMIT;
  addMismatch(target, exactUlimit === true, 'HostConfig.Ulimits', `array(length=${ulimits?.length ?? 0},nofile256=${exactUlimit === true})`,
    'array(length=1,nofile256=true)');
  return target;
}

type MountExpectation = { type: 'bind' | 'volume'; destination: string; rw: boolean; source?: string; name?: string };

function safeMountDestination(destination: string) {
  return ['/repo', '/run/egress', CREDENTIAL_DIRECTORY, '/scratch', '/tmp'].includes(destination) ? destination : 'other';
}

function safeMountSummary(mounts: readonly InspectedContainer['Mounts'][number][]) {
  const entries = mounts.slice(0, 8).map(mount => {
    const type = ['bind', 'tmpfs', 'volume'].includes(mount.Type) ? mount.Type : 'other';
    return `${type}:${safeMountDestination(mount.Destination)}:${mount.RW ? 'rw' : 'ro'}`;
  }).join(',');
  return `count=${mounts.length},entries=[${entries}${mounts.length > 8 ? ',more' : ''}]`;
}

function safeModeMatches(modeValue: string | undefined, rw: boolean, allowedExtras: readonly string[]) {
  const mode = commaOptions(modeValue);
  if (mode === null) return false;
  const permission = rw ? 'rw' : 'ro';
  const opposite = rw ? 'ro' : 'rw';
  return !mode.includes(opposite) && mode.every(value => value === permission || allowedExtras.includes(value));
}

function mountMismatches(observed: InspectedContainer['Mounts'][number] | undefined, expected: MountExpectation,
  field: string, mismatches: InspectMismatch[]) {
  if (!observed) {
    mismatches.push({ field, observed: 'missing', expected: `${expected.type}:${expected.rw ? 'rw' : 'ro'}` });
    return;
  }
  addMismatch(mismatches, observed.Type === expected.type, `${field}.Type`,
    ['bind', 'volume'].includes(observed.Type) ? observed.Type : 'other', expected.type);
  addMismatch(mismatches, observed.Destination === expected.destination, `${field}.Destination`,
    observed.Destination === expected.destination ? 'exact' : 'different_path', 'exact');
  addMismatch(mismatches, observed.RW === expected.rw, `${field}.RW`, String(observed.RW), String(expected.rw));
  if (expected.type === 'bind') {
    addMismatch(mismatches, observed.Source === expected.source, `${field}.Source`,
      observed.Source === expected.source ? 'exact' : 'different_path', 'exact');
    addMismatch(mismatches, safeModeMatches(observed.Mode, expected.rw, []), `${field}.Mode`,
      `known=${commaOptions(observed.Mode)?.filter(value => value === 'ro' || value === 'rw').join(',') || 'none'}`,
      expected.rw ? 'empty-or-rw' : 'empty-or-ro');
    addMismatch(mismatches, observed.Propagation === 'rprivate', `${field}.Propagation`,
      observed.Propagation === 'rprivate' ? 'rprivate' : 'other', 'rprivate');
  } else if (expected.type === 'volume') {
    addMismatch(mismatches, observed.Name === expected.name, `${field}.Name`, observed.Name === expected.name ? 'exact' : 'different', 'exact');
    addMismatch(mismatches, observed.Driver === 'local', `${field}.Driver`, observed.Driver === 'local' ? 'local' : 'other', 'local');
    const sourceMatches = expected.source ? observed.Source === expected.source
      : observed.Source.startsWith('/') && observed.Source.endsWith(`/${expected.name}/_data`);
    addMismatch(mismatches, sourceMatches, `${field}.Source`, sourceMatches ? 'local_volume_path' : 'different_or_nonlocal_path',
      expected.source ? 'exact_volume_mountpoint' : 'local_volume_path');
    const mode = commaOptions(observed.Mode);
    const safeMode = safeModeMatches(observed.Mode, expected.rw, ['z']);
    addMismatch(mismatches, safeMode, `${field}.Mode`, `known=${mode?.filter(value => ['z', 'ro', 'rw'].includes(value)).join(',') || 'none'}`,
      expected.rw ? 'empty-z-or-rw' : 'empty-z-or-ro');
    addMismatch(mismatches, observed.Propagation === '', `${field}.Propagation`, observed.Propagation === '' ? 'empty' : 'other', 'empty');
  }
}

function canonicalTmpfsOptions(value: string | undefined) {
  const options = commaOptions(value);
  if (options === null) return null;
  const normalized = options.map(option => {
    const [key, rawValue, extra] = option.split('=');
    if (extra !== undefined) return null;
    if (rawValue === undefined) return key!;
    if (key === 'size') {
      const match = /^(\d+)([kmgt]?)$/.exec(rawValue);
      if (!match) return null;
      const scale = ['', 'k', 'm', 'g', 't'].indexOf(match[2]!);
      const bytes = Number(match[1]) * (1024 ** scale);
      return Number.isSafeInteger(bytes) ? `size=${bytes}` : null;
    }
    if (key === 'mode') {
      if (!/^[0-7]{3,4}$/.test(rawValue)) return null;
      return `mode=${Number.parseInt(rawValue, 8)}`;
    }
    return `${key}=${rawValue}`;
  });
  if (normalized.some(option => option === null)) return null;
  const result = normalized as string[];
  return new Set(result).size === result.length ? result.sort() : null;
}

function hostMountTmpfsOptions(mount: z.infer<typeof hostMountSchema>) {
  if (mount.Type !== 'tmpfs' || mount.Source && mount.Source !== '' || mount.ReadOnly === undefined || !mount.TmpfsOptions) return null;
  const raw = [mount.ReadOnly ? 'ro' : 'rw'];
  for (const option of mount.TmpfsOptions.Options ?? []) {
    if (option.some(part => !/^[a-z0-9]+$/i.test(part))) return null;
    raw.push(option.length === 1 ? option[0]! : `${option[0]}=${option[1]}`);
  }
  if (mount.TmpfsOptions.SizeBytes !== undefined) raw.push(`size=${mount.TmpfsOptions.SizeBytes}`);
  if (mount.TmpfsOptions.Mode !== undefined) raw.push(`mode=${mount.TmpfsOptions.Mode.toString(8).padStart(4, '0')}`);
  return canonicalTmpfsOptions(raw.join(','));
}

function tmpfsMismatches(observed: InspectedContainer, expected: Readonly<Record<string, string>> | undefined,
  mismatches: InspectMismatch[]) {
  const before = mismatches.length;
  const map = observed.HostConfig.Tmpfs;
  const mapEntries = map ? Object.entries(map) : [];
  const mounts = (observed.HostConfig.Mounts ?? []).filter(mount => mount.Type === 'tmpfs');
  const expectedEntries = expected ? Object.entries(expected) : [];
  if (!expected) {
    addMismatch(mismatches, mapEntries.length === 0, 'HostConfig.Tmpfs', `keys=${mapEntries.length}`, 'keys=0');
    addMismatch(mismatches, mounts.length === 0, 'HostConfig.Mounts[tmpfs]', `count=${mounts.length}`, 'count=0');
  } else {
    addMismatch(mismatches, mapEntries.length > 0 || mounts.length > 0, 'HostConfig.tmpfs_source',
      `map=${mapEntries.length},mounts=${mounts.length}`, 'present');
    if (mapEntries.length > 0) {
      addMismatch(mismatches, mapEntries.length === expectedEntries.length, 'HostConfig.Tmpfs',
        `keys=${mapEntries.length}`, `keys=${expectedEntries.length}`);
      for (const [destination, options] of expectedEntries) {
        addMismatch(mismatches, exactCommaOptions(map?.[destination], options),
          `HostConfig.Tmpfs[${destination === '/tmp' ? 'tmp' : 'scratch'}]`,
          `known=${commaOptions(map?.[destination])?.filter(value => /^(?:rw|ro|nosuid|nodev|noexec|uid=\d+|gid=\d+|mode=\d+|size=\d+[a-z]?)$/.test(value)).join(',') || 'none'}`,
          `exact_option_set=${commaOptions(options)?.length ?? 0}`);
      }
    }
    if (mounts.length > 0) {
      addMismatch(mismatches, mounts.length === expectedEntries.length, 'HostConfig.Mounts[tmpfs]',
        `count=${mounts.length}`, `count=${expectedEntries.length}`);
      const destinations = new Set(mounts.map(mount => mount.Target));
      addMismatch(mismatches, destinations.size === mounts.length, 'HostConfig.Mounts[tmpfs].Target',
        `unique=${destinations.size},count=${mounts.length}`, `unique=${mounts.length}`);
      for (const [destination, options] of expectedEntries) {
        const mount = mounts.find(candidate => candidate.Target === destination);
        const actual = mount && hostMountTmpfsOptions(mount);
        const wanted = canonicalTmpfsOptions(options);
        addMismatch(mismatches, actual !== undefined && actual !== null && wanted !== null && exactStrings(actual, wanted),
          `HostConfig.Mounts[tmpfs:${destination === '/tmp' ? 'tmp' : 'scratch'}]`,
          mount ? `target=exact,options=${actual?.length ?? 0}` : 'target=missing',
          `target=exact,options=${wanted?.length ?? 0}`);
      }
    }
  }
  if (mismatches.length > before) {
    const mapDestinations = mapEntries.map(([destination]) => safeMountDestination(destination));
    const mountDestinations = mounts.map(mount => safeMountDestination(mount.Target));
    mismatches.splice(before, 0, { field: 'Tmpfs.observed',
      observed: `map=[${mapDestinations.join(',')}],mounts=[${mountDestinations.join(',')}]`,
      expected: expected ? `destinations=${expectedEntries.length},exact_options=true` : 'none' });
  }
}

function exactLabels(labels: Readonly<Record<string, string>> | null, expected: Readonly<Record<string, string>>) {
  return labels !== null && Object.keys(labels).length === Object.keys(expected).length
    && Object.entries(expected).every(([key, value]) => labels[key] === value);
}

function volumeMismatches(volume: InspectedVolume, expected: { name: string; turn: string; attempt: string }) {
  const mismatches: InspectMismatch[] = [];
  addMismatch(mismatches, volume.Name === expected.name, 'Volume.Name', volume.Name === expected.name ? 'exact' : 'different', 'exact');
  addMismatch(mismatches, volume.Driver === 'local', 'Volume.Driver', volume.Driver === 'local' ? 'local' : 'other', 'local');
  const mountpointMatches = volume.Mountpoint.startsWith('/') && volume.Mountpoint.endsWith(`/${expected.name}/_data`);
  addMismatch(mismatches, mountpointMatches, 'Volume.Mountpoint',
    mountpointMatches ? 'local_volume_path' : 'different_or_nonlocal_path', 'local_volume_path');
  addMismatch(mismatches, exactLabels(volume.Labels, { 'gogo.v2.turn': expected.turn, 'gogo.v2.attempt': expected.attempt }),
    'Volume.Labels', `keys=${volume.Labels ? Object.keys(volume.Labels).length : 0},binding=checked`, 'keys=2,binding=exact');
  const options = volume.Options;
  addMismatch(mismatches, options !== null && Object.keys(options).length === 3, 'Volume.Options',
    `keys=${options ? Object.keys(options).length : 0}`, 'keys=3');
  addMismatch(mismatches, options?.type === 'tmpfs', 'Volume.Options.type', options?.type === 'tmpfs' ? 'tmpfs' : 'other', 'tmpfs');
  addMismatch(mismatches, options?.device === 'tmpfs', 'Volume.Options.device', options?.device === 'tmpfs' ? 'tmpfs' : 'other', 'tmpfs');
  addMismatch(mismatches, exactCommaOptions(options?.o, CREDENTIAL_VOLUME_OPTIONS), 'Volume.Options.o',
    `known=${commaOptions(options?.o)?.filter(value => ['nosuid', 'nodev', 'noexec', `size=${CREDENTIAL_VOLUME_BYTES}`].includes(value)).join(',') || 'none'}`,
    `nodev,noexec,nosuid,size=${CREDENTIAL_VOLUME_BYTES}`);
  return mismatches;
}

function requiredLabelsMatch(labels: Readonly<Record<string, string>> | null, expected: Readonly<Record<string, string>>) {
  return labels !== null && Object.entries(expected).every(([key, value]) => labels[key] === value);
}

export type ContainerExpectation = {
  id?: string; image: string; name: string; labels: Readonly<Record<string, string>>; user?: string;
  entrypoint: readonly string[]; command: readonly string[]; running?: boolean; networkMode?: string;
  workdir?: string; capAdd?: readonly string[]; memory: number; mounts: readonly MountExpectation[]; tmpfs?: Readonly<Record<string, string>>;
};

function containerMismatches(observed: InspectedContainer, expected: ContainerExpectation) {
  const mismatches: InspectMismatch[] = [];
  if (expected.id) addMismatch(mismatches, observed.Id === expected.id, 'Id', observed.Id === expected.id ? 'exact' : 'different', 'exact');
  addMismatch(mismatches, observed.Image === expected.image, 'Image', observed.Image === expected.image ? 'exact' : 'different', 'exact');
  addMismatch(mismatches, observed.Name === '/' + expected.name, 'Name', observed.Name === '/' + expected.name ? 'exact' : 'different', 'exact');
  addMismatch(mismatches, requiredLabelsMatch(observed.Config.Labels, expected.labels), 'Config.Labels',
    `keys=${observed.Config.Labels ? Object.keys(observed.Config.Labels).length : 0},binding=checked`, 'required_binding=exact');
  if (expected.user !== undefined) {
    addMismatch(mismatches, observed.Config.User === expected.user, 'Config.User',
      /^\d+(?::\d+)?$/.test(observed.Config.User ?? '') ? observed.Config.User! : 'other', expected.user);
  }
  if (expected.workdir !== undefined) {
    addMismatch(mismatches, observed.Config.WorkingDir === expected.workdir, 'Config.WorkingDir', 'inspected', expected.workdir);
  }
  addMismatch(mismatches, exactStrings(observed.Config.Entrypoint, expected.entrypoint), 'Config.Entrypoint',
    `array(length=${observed.Config.Entrypoint?.length ?? 0},exact=false)`, `array(length=${expected.entrypoint.length},exact=true)`);
  addMismatch(mismatches, exactStrings(observed.Config.Cmd, expected.command), 'Config.Cmd',
    `array(length=${observed.Config.Cmd?.length ?? 0},exact=false)`, `array(length=${expected.command.length},exact=true)`);
  if (expected.running !== undefined) {
    addMismatch(mismatches, observed.State.Running === expected.running, 'State.Running', String(observed.State.Running), String(expected.running));
  }
  addMismatch(mismatches, observed.HostConfig.ReadonlyRootfs, 'HostConfig.ReadonlyRootfs',
    String(observed.HostConfig.ReadonlyRootfs), 'true');
  if (expected.networkMode !== undefined) {
    addMismatch(mismatches, observed.HostConfig.NetworkMode === expected.networkMode, 'HostConfig.NetworkMode',
      observed.HostConfig.NetworkMode === 'none' ? 'none' : 'other', expected.networkMode);
  }
  addMismatch(mismatches, exactCapabilities(observed.HostConfig.CapDrop, ['ALL']), 'HostConfig.CapDrop',
    safeCapabilitySummary(observed.HostConfig.CapDrop), '[ALL]');
  addMismatch(mismatches, expected.capAdd ? exactCapabilities(observed.HostConfig.CapAdd, expected.capAdd)
    : noCapabilities(observed.HostConfig.CapAdd), 'HostConfig.CapAdd', safeCapabilitySummary(observed.HostConfig.CapAdd),
    expected.capAdd ? safeCapabilitySummary([...expected.capAdd]) : 'null-or-empty');
  addMismatch(mismatches, exactNoNewPrivileges(observed.HostConfig.SecurityOpt), 'HostConfig.SecurityOpt',
    safeSecuritySummary(observed.HostConfig.SecurityOpt), '[no-new-privileges=true]');
  exactResourceControls(observed, expected.memory, mismatches);
  const mountMismatchStart = mismatches.length;
  addMismatch(mismatches, observed.Mounts.length === expected.mounts.length, 'Mounts',
    `count=${observed.Mounts.length}`, `count=${expected.mounts.length}`);
  const destinations = new Set(observed.Mounts.map(mount => mount.Destination));
  addMismatch(mismatches, destinations.size === observed.Mounts.length, 'Mounts.Destination',
    `unique=${destinations.size},count=${observed.Mounts.length}`, `unique=${observed.Mounts.length}`);
  for (const mount of expected.mounts) {
    mountMismatches(observed.Mounts.find(candidate => candidate.Destination === mount.destination), mount,
      `Mounts[${mount.type}]`, mismatches);
  }
  if (mismatches.length > mountMismatchStart) {
    mismatches.splice(mountMismatchStart, 0, { field: 'Mounts.observed', observed: safeMountSummary(observed.Mounts),
      expected: `count=${expected.mounts.length},exact_identity=true` });
  }
  tmpfsMismatches(observed, expected.tmpfs, mismatches);
  return mismatches;
}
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

async function providerLogin(operatorHome: string, provider: Turn['provider'], claudeTokenFile?: string,
  pilotForbiddenRoots?: readonly string[], { g5, canary }: { g5: boolean; canary: boolean } = { g5: false, canary: false }) {
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  const parents: { path: string; handle: Awaited<ReturnType<typeof open>> }[] = [];
  try {
    const useToken = provider === 'claude' && claudeTokenFile !== undefined;
    const file = await exactPath(useToken ? claudeTokenFile
      : join(await exactPath(operatorHome), provider === 'codex' ? '.codex/auth.json' : '.claude/.credentials.json'));
    const verify = pilotForbiddenRoots && requirePilotClaudePath(file, pilotForbiddenRoots);
    // Root-controlled G5 ancestors can be searchable without permitting directory reads.
    const homeBefore = g5 ? await requireHomeCustody(operatorHome) : undefined;
    const paths: string[] = [];
    for (let parent = dirname(file); parent !== '/' && !homeBefore?.has(parent); parent = dirname(parent)) {
      paths.unshift(parent);
    }
    for (const path of paths) {
      const parent = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      parents.push({ path, handle: parent });
      if (!(await parent.stat()).isDirectory()) throw new Error('unsafe_provider_parent');
    }
    const before = await lstat(file);
    handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const auth = await handle.stat();
    verify?.(auth);
    const homeAfter = homeBefore && await requireHomeCustody(operatorHome);
    const stableHome = !homeBefore || [...homeBefore].every(([path, before]) => {
      const after = homeAfter?.get(path);
      return after && before.dev === after.dev && before.ino === after.ino
        && before.mode === after.mode && before.gid === after.gid;
    });
    const after = await lstat(file);
    const stableParents = (await Promise.all(parents.map(async parent => {
      const [held, current] = await Promise.all([parent.handle.stat(), lstat(parent.path)]);
      return held.isDirectory() && current.isDirectory() && held.dev === current.dev && held.ino === current.ino
        && (!g5 || (held.uid === 502 && current.uid === 502 && !((held.mode | current.mode) & 0o022)));
    }))).every(Boolean);
    const stable = before.isFile() && after.isFile() && before.dev === auth.dev && before.ino === auth.ino
      && after.dev === auth.dev && after.ino === auth.ino && stableParents && stableHome;
    if (stable && auth.size <= CREDENTIAL_VOLUME_BYTES && (useToken ? isClaudeTokenFile(auth, process.getuid?.())
      : auth.isFile() && auth.uid !== 0 && !(auth.mode & 0o077) && auth.size > 0)) {
      let marker: Buffer | undefined;
      if (canary) {
        // Read through the verified FD and retain the exact bytes to send to the helper.
        const bytes = Buffer.alloc(auth.size + 1);
        let size = 0;
        while (size < bytes.length) {
          const { bytesRead } = await handle.read(bytes, size, bytes.length - size, size);
          if (bytesRead === 0) break;
          size += bytesRead;
        }
        if (size !== auth.size || !isCustodyCanaryMarker(bytes.toString('latin1', 0, size))) {
          bytes.fill(0);
          throw new Error('unsafe_provider_login');
        }
        marker = bytes.subarray(0, size);
      }
      await Promise.all(parents.map(parent => parent.handle.close()));
      return { handle, auth, marker, source: useToken ? 'claude_token' as const : 'provider_login' as const,
        name: useToken ? 'provider-token' as const : 'provider-auth' as const,
        destination: useToken ? CLAUDE_TOKEN_MOUNT : PROVIDER_AUTH_MOUNT };
    }
  } catch { /* Discard credential paths and filesystem diagnostics. */ }
  await Promise.all(parents.map(parent => parent.handle.close().catch(() => {})));
  await handle?.close().catch(() => {});
  throw failed('unsafe_provider_login', undefined, 'auth');
}

export type PreparedLaunch = {
  start(token: EffectFenceToken & { checkLease: (signal: AbortSignal) => Promise<void>;
    beforeDispatch?: (signal: AbortSignal) => Promise<void> }, signal: AbortSignal,
    onCanaryReady?: () => void): Promise<{ code: number; output: string; model: string; stderr: string;
      preTurnRefusal?: 'auth'; canaryAttachStopped?: true }>;
  cleanup(): Promise<boolean>;
  didStart(): boolean;
};

export type G5CredentialStage = {
  args: string[];
  mounts: ContainerExpectation['mounts'];
  colimaWorktree?: true;
  cleanup(): Promise<boolean>;
};

export type CredentialReconciliation = {
  provider: Turn['provider']; slotNonce: string; tenant: string; request: string; released: boolean;
};

export class DockerLauncher {
  constructor(private readonly docker: DockerClient, private readonly config: {
    image: string; egressImage: string; operatorHome: string; daemonId: string;
    egressPrefix: string; credentialState: string; claudeTokenFile?: string;
    pilotCritic?: Readonly<{ tenant: string; tokenFile: string; forbiddenRoots: readonly string[]; mode?: PilotCriticMode }>;
    g5Credential?: Readonly<{ tenant: string; credentialRef: string; operatorHome: string; claudeTokenFile?: never }>;
    credentialBindings?: Readonly<Record<string, Partial<Record<Turn['provider'], {
      operatorHome: string; claudeTokenFile?: string;
    }>>>>;
  }) {
    this.inventory = new CredentialInventory(config.credentialState);
  }

  readonly inventory: CredentialInventory;
  readonly #live = new Set<string>();
  #recovering: Promise<CredentialReconciliation[]> | undefined;

  async #daemon(signal?: AbortSignal) {
    const result = await this.docker(['info', '--format', '{{.ID}}'], signal ? { signal } : undefined);
    if (successful(result) !== this.config.daemonId || !this.config.daemonId) {
      throw failed('unexpected_docker_daemon', undefined, 'identity_unverified');
    }
  }

  async #image(ref: string) {
    const json = successful(await this.docker(['image', 'inspect', configuredImage.parse(ref)]));
    try { return imageInspectSchema.parse(JSON.parse(json))[0]!; }
    catch (error) { throw failed(schemaMismatchMessage('image_state_unverified', error), undefined, 'identity_unverified'); }
  }

  async #inspect(reference: string) {
    const json = successful(await this.docker(['container', 'inspect', reference], { timeout: DOCKER_INSPECT_MS }));
    try { return inspectSchema.parse(JSON.parse(json))[0]!; }
    catch (error) { throw failed(schemaMismatchMessage('container_state_unverified', error), undefined, 'identity_unverified'); }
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
      catch (error) { throw failed(schemaMismatchMessage('credential_volume_state_unknown', error), result, 'identity_unverified'); }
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
    const base = observed?.Id === found && observed.Name === '/' + name && observed.Image === record.imageId
      && observed.Config.Labels?.['gogo.v2.turn'] === record.slotNonce
      && observed.Config.Labels?.['gogo.v2.attempt'] === record.attemptId
      && credentialMount.length === 1;
    const credentialMountMismatches: InspectMismatch[] = [];
    mountMismatches(credentialMount[0], { type: 'volume', name: record.volumeName, destination: CREDENTIAL_DIRECTORY,
      rw: kind === 'helper' }, 'Mounts[credential]', credentialMountMismatches);
    const isolated = observed?.HostConfig.ReadonlyRootfs && observed.HostConfig.NetworkMode === 'none'
      && exactCapabilities(observed.HostConfig.CapDrop, ['ALL']) && exactNoNewPrivileges(observed.HostConfig.SecurityOpt)
      && exactResourceControls(observed, kind === 'agent' ? AGENT_MEMORY_BYTES : 0).length === 0
      && credentialMountMismatches.length === 0;
    const owned = kind === 'helper'
      ? base && observed?.Config.User === '0:0' && credentialMount[0]?.RW === true
        && exactStrings(observed.Config.Entrypoint, ['node'])
        && exactStrings(observed.Config.Cmd, ['--disable-warning=ExperimentalWarning',
          '--experimental-strip-types', entry, 'credential-write', record.source === 'claude_token' ? 'provider-token' : 'provider-auth',
          ...(record.colimaWorktree ? ['colima'] : [])])
        && isolated && mounts.length === 1 && exactCapabilities(observed.HostConfig.CapAdd, ['CHOWN'])
      : base && observed?.Config.User === `${AGENT_UID}:${AGENT_UID}` && credentialMount[0]?.RW === false
        && (kind === 'agent' || exactStrings(observed.Config.Entrypoint, ['node']))
        // The verified ID binds the immutable command, entrypoint and environment checked before start.
        && (kind === 'agent' ? record.agentIdentityVerified && record.agentId === found
            && exactStrings(observed.Config.Cmd, record.agentCommand)
            && (record.pilotCriticMode === undefined || (matchesCriticMode(observed.Config.Env, record.pilotCriticMode)
              && exactStrings(observed.Config.Entrypoint, agentEntrypointCommand)))
          : exactStrings(observed.Config.Cmd, ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', entry, 'credential-hold']))
        && isolated && (kind === 'agent' || mounts.length === 1) && noCapabilities(observed.HostConfig.CapAdd);
    return Boolean(owned) && this.#removeContainer(found, name);
  }

  // Only a validated removal followed by absence can settle a still-pending create.
  async #removeVolume(record: CredentialInventoryRecord) {
    const volume = await this.#volume(record.volumeName);
    if (!volume) return !record.dispatched.volume || record.dispatched.holder;
    if (!record.dispatched.volume || volumeMismatches(volume, { name: record.volumeName, turn: record.slotNonce,
      attempt: record.attemptId }).length) return false;
    await this.#daemon();
    const removed = await this.docker(['volume', 'rm', record.volumeName], { timeout: DOCKER_START_MS });
    return removed.code === 0 && !removed.interrupted && !removed.timedOut && await this.#volume(record.volumeName) === null;
  }

  reconcile(retired?: (record: CredentialInventoryRecord) => boolean): Promise<CredentialReconciliation[]> {
    this.#recovering ??= this.#recover(retired).finally(() => { this.#recovering = undefined; });
    return this.#recovering;
  }

  async recoverG5Credentials(nonce: string): Promise<boolean> {
    if (this.#live.has(nonce)) return false;
    const recovered = await this.#recover(undefined, nonce);
    return recovered[0]?.released ?? true;
  }

  async #recover(retired?: (record: CredentialInventoryRecord) => boolean, nonce?: string): Promise<CredentialReconciliation[]> {
    const records = this.inventory.records().filter(record => !this.#live.has(record.slotNonce) && (!nonce || record.slotNonce === nonce));
    if (!records.length) return [];
    const outcomes: CredentialReconciliation[] = [];
    let daemonVerified = false;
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
      const bits = record.dispatched;
      const none = !Object.values(bits).some(Boolean);
      if ((record.agentId && !bits.agent) || (record.helperId && !bits.helper) || (record.holderId && !bits.holder)
          || (bits.agent && !bits.helper) || (bits.helper && !bits.holder) || (bits.holder && !bits.volume)
          || (none && record.phase !== 'intent' && record.phase !== 'released')
          || (none && record.phase === 'intent' && Object.values(record.verifiedRemoval).some(Boolean))
          || (bits.volume && !bits.holder && record.verifiedRemoval.volume && !record.volumeRemovalWitness)) {
        quarantine();
        continue;
      }
      if (record.phase === 'released') {
        if (retired?.(record)) this.inventory.retireReleased(record);
        else outcome(true);
        continue;
      }
      if (none) {
        update({ phase: 'released', verifiedRemoval: { agent: true, helper: true, holder: true, volume: true } });
        outcome(true);
        continue;
      }
      if (!daemonVerified) {
        await this.#daemon();
        daemonVerified = true;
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
        if (!await this.#removeVolume(record).catch(() => false)) {
          quarantine();
          continue;
        }
        verified = { ...verified, volume: true };
        update({ verifiedRemoval: verified, ...(!bits.holder && bits.volume && { volumeRemovalWitness: true }) });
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

  prepare(turn: Turn, role: Role, treeInput: string, prompt: string, signal?: AbortSignal, selected?: Extract<RouteSelection, { provider: 'codex' | 'claude' }>): Promise<PreparedLaunch> {
    return this.#prepare(turn, role, treeInput, prompt, signal, undefined, selected);
  }

  stageG5(turn: Turn, tree: string, credentialRef: string, token: EffectFenceToken,
    checkLease: (signal: AbortSignal) => Promise<void>, signal: AbortSignal): Promise<G5CredentialStage> {
    return this.#prepare(turn, 'investigator', tree, '', signal, { credentialRef, token, checkLease });
  }

  async verifyG5Container(expected: ContainerExpectation): Promise<boolean> {
    await this.#daemon();
    const observed = await this.#inspect(expected.id!);
    return containerMismatches(observed, expected).length === 0;
  }

  #prepare(turn: Turn, role: Role, treeInput: string, prompt: string, signal?: AbortSignal,
    g5?: undefined, selected?: Extract<RouteSelection, { provider: 'codex' | 'claude' }>): Promise<PreparedLaunch>;
  #prepare(turn: Turn, role: Role, treeInput: string, prompt: string, signal: AbortSignal,
    g5: { credentialRef: string; token: EffectFenceToken; checkLease: (signal: AbortSignal) => Promise<void> }): Promise<G5CredentialStage>;
  async #prepare(turn: Turn, role: Role, treeInput: string, prompt: string, signal?: AbortSignal,
    g5?: { credentialRef: string; token: EffectFenceToken; checkLease: (signal: AbortSignal) => Promise<void> }, selected?: Extract<RouteSelection, { provider: 'codex' | 'claude' }>): Promise<PreparedLaunch | G5CredentialStage> {
    signal?.throwIfAborted();
    if (selected && selected.provider !== CLI_ROUTES[role].provider) throw new Error('invalid_agent_input');
    const route = selected ?? CLI_ROUTES[role];
    const { provider } = route;
    if (turn.provider !== provider || Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) throw new Error('invalid_agent_input');
    const name = `v2-node-${z.uuid().parse(turn.nonce)}`;
    const sidecar = `${z.string().regex(/^[a-z][a-z0-9-]{2,40}$/).parse(this.config.egressPrefix)}-${provider}`;
    const critic = this.config.pilotCritic;
    if (critic && (g5 || role !== 'challenger' || critic.tenant !== turn.tenant)) throw new Error('pilot_critic_binding');
    const criticMode = critic ? critic.mode ?? 'provider' : undefined;
    const canary = criticMode === 'canary';
    const tree = critic ? undefined : await exactPath(treeInput);
    const colimaWorktree = Boolean(g5 && process.platform === 'darwin');
    const configuredBinding = this.config.credentialBindings?.[turn.tenant]?.[provider];
    const g5Binding = this.config.g5Credential;
    const binding = g5 ? (g5Binding?.tenant === turn.tenant && g5Binding.credentialRef === g5.credentialRef
      && process.getuid?.() === 502 ? g5Binding : undefined) : critic
      ? { operatorHome: this.config.operatorHome, claudeTokenFile: critic.tokenFile }
      : this.config.credentialBindings ? configuredBinding
      : this.inventory.matchesLegacyBinding(provider, turn.tenant) ? this.config : undefined;
    if (!binding) throw new PreStartLauncherError('credential_tenant_binding_required', launchFailure(null, '', 'auth'));
    const login = await providerLogin(binding.operatorHome, provider, binding.claudeTokenFile, critic?.forbiddenRoots,
      { g5: Boolean(g5), canary });
    if (g5 && login.auth.uid !== 502) {
      await login.handle.close();
      throw new PreStartLauncherError('credential_owner_required', launchFailure(null, '', 'auth'));
    }
    const binds = tree === undefined ? [] : ['--mount', `type=bind,src=${tree},dst=/repo,readonly`];
    const workdir = critic ? '/scratch' : '/repo';
    const verify = async () => {
      await this.#daemon(signal);
      const [agentImage, proxyImage, proxy] = await Promise.all([this.#image(this.config.image), this.#image(this.config.egressImage),
        this.#inspect(sidecar)]);
      if (!agentImage.Config.Entrypoint || !proxyImage.Config.Entrypoint) {
        throw failed('unverified_image_entrypoint', undefined, 'identity_unverified');
      }
      if (canary && !exactStrings(agentImage.Config.Entrypoint, agentEntrypointCommand)) {
        throw failed('unverified_canary_entrypoint', undefined, 'identity_unverified');
      }
      const proxyMismatches = containerMismatches(proxy, { image: proxyImage.Id, name: sidecar,
        labels: { 'gogo.v2.egress': provider }, entrypoint: proxyImage.Config.Entrypoint, command: ['proxy', provider],
        running: true, memory: AGENT_MEMORY_BYTES,
        mounts: [{ type: 'volume', name: sidecar, destination: '/run/egress', rw: true }] });
      if (proxyMismatches.length) throw failed(mismatchMessage('unverified_provider_egress', proxyMismatches), undefined, 'egress');
      successful(await this.docker(['exec', proxy.Id, 'node', '--experimental-strip-types', entry, 'probe'],
        signal ? { signal } : undefined));
      if (tree !== undefined) await this.#probeBinds(agentImage.Id, binds, signal);
      return { image: agentImage.Id, entrypoint: agentImage.Config.Entrypoint };
    };
    const verified = await verify().catch(async error => {
      await login.handle.close().catch(() => {});
      throw error;
    });
    const { image, entrypoint: agentEntrypoint } = verified;
    const scratch = `rw,nosuid,nodev,noexec,uid=${AGENT_UID},gid=${AGENT_UID},mode=0700,size=256m`;
    const temp = 'rw,nosuid,nodev,noexec,size=16m';
    const command = [provider, ...cliArgs(role, route)];
    const argv = ['create', '--interactive', '--name', name, '--label', `gogo.v2.turn=${turn.nonce}`,
      ...controls, '--memory=512m', '--network=none', '--user', `${AGENT_UID}:${AGENT_UID}`, `--workdir=${workdir}`,
      '--tmpfs', `/scratch:${scratch}`, '--tmpfs', `/tmp:${temp}`,
      ...binds,
      '--mount', `type=volume,src=${sidecar},dst=/run/egress,readonly,volume-nocopy`,
      ...(canary ? ['--env', CUSTODY_CANARY_ENV + '=canary'] : []),
      image, ...command];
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
    const agentInspectionMismatches = (observed: InspectedContainer, attemptId: string, running?: boolean, id?: string) => {
      const mismatches = containerMismatches(observed, { ...(id ? { id } : {}), image, name,
        labels: { 'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': attemptId }, user: `${AGENT_UID}:${AGENT_UID}`,
        entrypoint: agentEntrypoint, command, ...(running === undefined ? {} : { running }), networkMode: 'none',
        memory: AGENT_MEMORY_BYTES, ...(critic && { workdir }), mounts: [
          ...(tree === undefined ? [] : [{ type: 'bind' as const, source: tree, destination: '/repo', rw: false }]),
          { type: 'volume', name: sidecar, destination: '/run/egress', rw: false },
          { type: 'volume', name: volumeName, destination: CREDENTIAL_DIRECTORY, rw: false },
        ], tmpfs: { '/scratch': scratch, '/tmp': temp } });
      if (criticMode) addMismatch(mismatches, matchesCriticMode(observed.Config.Env, criticMode),
        `Config.Env.${CUSTODY_CANARY_ENV}`, 'binding_mismatch', criticMode);
      return mismatches;
    };
    const update = (change: Partial<CredentialInventoryRecord>) => {
      if (!delivery) throw new Error('credential_inventory_missing');
      delivery = this.inventory.write({ ...delivery, ...change, revision: delivery.revision + 1, updatedAt: new Date().toISOString() });
    };
    const closeSource = async () => {
      if (sourceClosed) return;
      sourceClosed = true;
      await login.handle.close().catch(() => {});
    };
    const dispatchFence = async (signal: AbortSignal, checkLease: (signal: AbortSignal) => Promise<void>) => {
      await this.#daemon(signal);
      await checkLease(signal);
      signal.throwIfAborted();
    };
    const credentialWrite = ['credential-write', login.name, ...(colimaWorktree ? ['colima'] : [])];
    const provision = async (token: EffectFenceToken, signal: AbortSignal, checkLease: (signal: AbortSignal) => Promise<void>) => {
      delivery = this.inventory.write({ version: 1, revision: 0, slotNonce: turn.nonce, attemptId: token.attemptId,
        leaseId: token.leaseId, leaseEpoch: token.leaseEpoch, tenant: turn.tenant, request: turn.request,
        daemonId: this.config.daemonId, provider, source: login.source, sourceBytes: login.auth.size, imageId: image,
        volumeName, holderName, helperName, holderId: null, helperId: null, agentId: null, agentCommand: command, phase: 'intent',
        ...(colimaWorktree && { colimaWorktree: true as const }),
        dispatched: { volume: false, holder: false, helper: false, agent: false },
        verifiedRemoval: { agent: false, helper: false, holder: false, volume: false }, updatedAt: new Date().toISOString() }, true);
      if (await this.#volume(volumeName)) throw failed('credential_volume_exists', undefined, 'identity_unverified');
      const labels = ['--label', `gogo.v2.turn=${turn.nonce}`, '--label', `gogo.v2.attempt=${token.attemptId}`];
      await dispatchFence(signal, checkLease);
      update({ phase: 'volume_create_dispatched', dispatched: { ...delivery.dispatched, volume: true } });
      const created = await this.docker(['volume', 'create', '--driver', 'local', '--opt', 'type=tmpfs', '--opt', 'device=tmpfs',
        '--opt', `o=${CREDENTIAL_VOLUME_OPTIONS}`, ...labels, volumeName], { signal, timeout: DOCKER_CREATE_MS });
      if (successful(created) !== volumeName) throw failed('credential_volume_create_failed', created);
      const volume = await this.#volume(volumeName);
      if (!volume) throw failed('credential_volume_unverified:inspect_mismatch:Volume observed=missing expected=present',
        undefined, 'identity_unverified');
      const volumeChecks = volumeMismatches(volume, { name: volumeName, turn: turn.nonce, attempt: token.attemptId });
      if (volumeChecks.length) throw failed(mismatchMessage('credential_volume_unverified', volumeChecks), undefined, 'identity_unverified');
      update({ phase: 'volume_created' });
      const runtime = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', entry];
      await dispatchFence(signal, checkLease);
      update({ phase: 'holder_create_dispatched', dispatched: { ...delivery.dispatched, holder: true } });
      const holderResult = await this.docker(['run', '--detach', '--name', holderName, ...labels, ...controls,
        '--network=none', '--user', `${AGENT_UID}:${AGENT_UID}`,
        '--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},readonly,volume-nocopy`,
        '--entrypoint', 'node', image, ...runtime.slice(1), 'credential-hold'], { signal, timeout: DOCKER_START_MS });
      const holderId = containerId.parse(successful(holderResult));
      const holder = await this.#inspect(holderId);
      const holderChecks = containerMismatches(holder, { id: holderId, image, name: holderName,
        labels: { 'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': token.attemptId }, user: `${AGENT_UID}:${AGENT_UID}`,
        entrypoint: ['node'], command: [...runtime.slice(1), 'credential-hold'], running: true, networkMode: 'none', memory: 0,
        mounts: [{ type: 'volume', name: volumeName, destination: CREDENTIAL_DIRECTORY, rw: false }] });
      if (holderChecks.length) throw failed(mismatchMessage('credential_holder_unverified', holderChecks), undefined, 'identity_unverified');
      update({ holderId, phase: 'holder_started' });
      if (canary) {
        const version = await this.docker(['exec', holderId, ...runtime, 'custody-canary-version'], { signal });
        if (version.interrupted || version.code !== 0 || version.output !== CUSTODY_CANARY_PROTOCOL) {
          throw failed('unsupported_canary_image', undefined, 'identity_unverified');
        }
      }
      await dispatchFence(signal, checkLease);
      update({ phase: 'helper_create_dispatched', dispatched: { ...delivery.dispatched, helper: true } });
      const helperCreate = await this.docker(['create', '--interactive', '--name', helperName, ...labels, ...controls,
        '--network=none', '--user', '0:0', '--cap-add=CHOWN',
        '--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},volume-nocopy`,
        '--entrypoint', 'node', image, ...runtime.slice(1), ...credentialWrite],
      { signal, timeout: DOCKER_CREATE_MS });
      const helperId = containerId.parse(successful(helperCreate));
      update({ helperId, phase: 'helper_created' });
      const helper = await this.#inspect(helperId);
      const helperChecks = containerMismatches(helper, { id: helperId, image, name: helperName,
        labels: { 'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': token.attemptId }, user: '0:0', entrypoint: ['node'],
        command: [...runtime.slice(1), ...credentialWrite], running: false, networkMode: 'none', capAdd: ['CHOWN'], memory: 0,
        mounts: [{ type: 'volume', name: volumeName, destination: CREDENTIAL_DIRECTORY, rw: true }] });
      if (helperChecks.length) throw failed(mismatchMessage('credential_helper_unverified', helperChecks), undefined, 'identity_unverified');
      const sourceBefore = await login.handle.stat();
      if (sourceBefore.dev !== login.auth.dev || sourceBefore.ino !== login.auth.ino || sourceBefore.size !== login.auth.size) {
        throw failed('provider_login_changed', undefined, 'auth');
      }
      await dispatchFence(signal, checkLease);
      const source = login.marker ?? login.handle.createReadStream({ autoClose: false, start: 0, end: login.auth.size - 1 });
      update({ phase: 'helper_start_dispatched' });
      const helperResult = await this.docker(['start', '--attach', '--interactive', helperId],
        { input: source, signal, timeout: DOCKER_START_MS });
      const sourceAfter = await login.handle.stat();
      await closeSource();
      const sourceBytes = Buffer.isBuffer(source) ? source.length : source.bytesRead;
      if (sourceBytes !== login.auth.size || sourceAfter.dev !== login.auth.dev || sourceAfter.ino !== login.auth.ino
          || sourceAfter.size !== login.auth.size) throw failed('provider_login_changed', undefined, 'auth');
      if (helperResult.code !== 0 || helperResult.interrupted || helperResult.output !== '') {
        throw failed('credential_helper_failed', { ...helperResult, stderr: '' });
      }
      const completedHelper = await this.#inspect(helperId);
      if (completedHelper.State.Running || completedHelper.State.ExitCode !== 0) {
        const completion: InspectMismatch[] = [];
        addMismatch(completion, !completedHelper.State.Running, 'State.Running', String(completedHelper.State.Running), 'false');
        addMismatch(completion, completedHelper.State.ExitCode === 0, 'State.ExitCode', String(completedHelper.State.ExitCode), '0');
        throw failed(mismatchMessage('credential_helper_unverified', completion), undefined, 'identity_unverified');
      }
      update({ phase: 'credential_written' });
      if (!await this.#removeContainer(helperId, helperName)) throw failed('credential_helper_removal_unverified');
      update({ phase: 'helper_removed', verifiedRemoval: { ...delivery.verifiedRemoval, helper: true } });
    };
    const confirmRemoval = async (id: string) => {
      await this.#daemon();
      const observed = await this.#inspect(id).catch(() => null);
      if (!delivery || !observed || agentInspectionMismatches(observed, delivery.attemptId, undefined, id).length) return false;
      return this.#removeContainer(id, name);
    };
    const start: PreparedLaunch['start'] = async (token, signal, onCanaryReady) => {
      const { checkLease } = token;
      signal.throwIfAborted();
      if (this.#recovering) await this.#recovering;
      signal.throwIfAborted();
      if (this.#live.has(turn.nonce)) throw new Error('credential_turn_active');
      this.#live.add(turn.nonce);
      started = true;
      try { await provision(token, signal, checkLease); }
      catch (error) { await closeSource(); throw error; }
      const args = [...argv.slice(0, 6), '--label', `gogo.v2.attempt=${token.attemptId}`, ...argv.slice(6)];
      const volumeMount = ['--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},readonly,volume-nocopy`];
      args.splice(args.indexOf(image), 0, ...volumeMount);
      const create = async () => {
        signal.throwIfAborted();
        agentAbsenceProven = false;
        await dispatchFence(signal, checkLease);
        update({ phase: 'agent_create_dispatched', dispatched: { ...delivery!.dispatched, agent: true } });
        return this.docker(args, { signal, timeout: DOCKER_CREATE_MS });
      };
      let result = await create();
      // Only a daemon create rejection plus an empty lookup can rule out a late create.
      if (mountRejected(result) && await this.#noTurnContainer(name, signal)) {
        agentAbsenceProven = true;
        await delay(BIND_RETRY_MS, undefined, { signal });
        signal.throwIfAborted();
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
      const agentChecks = agentInspectionMismatches(observed, token.attemptId, false, identity);
      if (agentChecks.length) {
        uncertain = true;
        throw failed(mismatchMessage('unverified_container_identity', agentChecks), result, 'identity_unverified');
      }
      identityVerified = true;
      await dispatchFence(signal, checkLease);
      await token.beforeDispatch?.(signal);
      signal.throwIfAborted();
      update({ phase: 'agent_start_dispatched', agentIdentityVerified: true });
      let ready = false;
      let readyOutput = '';
      result = await this.docker(['start', '--attach', '--interactive', identity], {
        input: prompt, signal, timeout: canary ? CUSTODY_CANARY_MAX_MS + LAUNCH_MS : LAUNCH_MS,
        ...(canary && { onStdout: (chunk: Buffer) => {
          if (ready || readyOutput.length > CUSTODY_CANARY_READY.length) return;
          readyOutput += chunk.toString('latin1');
          if (readyOutput === CUSTODY_CANARY_READY) {
            ready = true;
            onCanaryReady?.();
          }
        } }),
      });
      // The attach client has exited. Cleanup still has to remove and verify the container.
      if (canary && ready && signal.aborted && result.interrupted && !result.timedOut && result.output === CUSTODY_CANARY_READY) {
        return { code: 0, output: '', stderr: '', model: route.model, canaryAttachStopped: true };
      }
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
      return { code: result.code, output: result.output, model: route.model, stderr: result.stderr ?? '',
        ...(observed.Config.Labels?.[PRE_TURN_AUTH_LABEL] === 'v1' && result.code === PRE_TURN_AUTH_EXIT
          && result.output === '' && { preTurnRefusal: 'auth' as const }) };
    };
    const cleanup = async () => {
      await closeSource();
      if (!started) return true;
      const quarantine = () => {
        if (delivery && delivery.phase !== 'released' && delivery.phase !== 'quarantined') update({ phase: 'quarantined' });
        return false;
      };
      if (!delivery) return false;
      if (!Object.values(delivery.dispatched).some(Boolean)) {
        update({ phase: 'released', verifiedRemoval: { agent: true, helper: true, holder: true, volume: true } });
        return true;
      }
      if (identity && !identityVerified) return quarantine();
      if (uncertain && !identity) {
        const found = await this.#findContainer(name);
        if (!found) return quarantine();
        const observed = await this.#inspect(found).catch(() => null);
        if (!observed || agentInspectionMismatches(observed, delivery.attemptId, undefined, found).length) return quarantine();
        identity = observed.Id;
        update({ agentId: identity, agentIdentityVerified: true, phase: 'agent_started' });
      }
      if (!clean && identity) clean = await confirmRemoval(identity).catch(() => false);
      if (!clean && identity) return quarantine();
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
      if (!await this.#removeVolume(delivery).catch(() => false)) return quarantine();
      update({ phase: 'volume_removed', verifiedRemoval: { ...delivery.verifiedRemoval, volume: true },
        ...(!delivery.dispatched.holder && delivery.dispatched.volume && { volumeRemovalWitness: true }) });
      update({ phase: 'released' });
      return true;
    };
    if (g5) {
      const deadline = signal!;
      if (this.#live.has(turn.nonce)) { await closeSource(); throw new Error('credential_turn_active'); }
      this.#live.add(turn.nonce);
      started = true;
      const finish = async () => {
        try { return await cleanup(); } finally { this.#live.delete(turn.nonce); }
      };
      try { await provision(g5.token, deadline, g5.checkLease); }
      catch (error) {
        if (!await finish()) throw new Error('credential_cleanup_unconfirmed');
        throw error;
      }
      return {
        ...(colimaWorktree && { colimaWorktree: true as const }),
        args: ['--mount', `type=volume,src=${sidecar},dst=/run/egress,readonly,volume-nocopy`,
          '--mount', `type=volume,src=${volumeName},dst=${CREDENTIAL_DIRECTORY},readonly,volume-nocopy`],
        mounts: [{ type: 'volume', name: sidecar, destination: '/run/egress', rw: false },
          { type: 'volume', name: volumeName, destination: CREDENTIAL_DIRECTORY, rw: false }],
        cleanup: finish,
      };
    }
    let running: ReturnType<PreparedLaunch['start']> | undefined;
    let stopping: Promise<boolean> | undefined;
    return {
      start: (...args) => {
        if (running || stopping) return Promise.reject(new Error('agent_already_started'));
        running = start(...args);
        return running;
      },
      didStart: () => started,
      cleanup: () => {
        stopping ??= (async () => {
          await running?.catch(() => {});
          try { return await cleanup(); } finally { if (started) this.#live.delete(turn.nonce); }
        })();
        return stopping;
      },
    };
  }
}

export function egressArguments(name: string, provider: 'codex' | 'claude', image: string) {
  if (!/^[a-z][a-z0-9-]{2,40}-(codex|claude)$/.test(name) || !name.endsWith('-' + provider)) throw new Error('invalid_egress_name');
  return ['run', '--detach', '--name', name, ...controls, '--memory=512m', '--label', `gogo.v2.egress=${provider}`,
    '--mount', `type=volume,src=${name},dst=/run/egress`, configuredImage.parse(image), 'proxy', provider];
}
