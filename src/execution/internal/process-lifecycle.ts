import { withEntryStageSync, withSlotStage } from './entry-diagnostic.ts';
import { redactGithubTokens } from '../../contracts/github.ts';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import {
  containerIdSchema, imageIdSchema, ProcessIdentitySchema, processStartSchema, stopEvidence, StopResultSchema,
} from '../../contracts/execution.ts';
import type {
  ExecutionProvider, ProcessIdentity, ProcessInventory, StopObservation, StopResult, StopUnconfirmedReason,
} from '../../contracts/execution.ts';
import type { RawUsage } from '../../contracts/usage.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import { controls, dockerInspectAbsentOutput, dockerObjectAbsent } from '../../launcher/docker.ts';
import type { ContainerExpectation, DockerClient, DockerLauncher, G5CredentialStage } from '../../launcher/docker.ts';
import type { ProviderSlots, Turn } from '../../launcher/slots.ts';
import { G5_COLIMA_WORKTREE_USER } from '../../launcher/pins.ts';
import { readCli } from '../../reasoning/receipt.ts';
import { WorkflowProjectionLag } from '../policy.ts';
import type { Admission } from '../policy.ts';
import { AttemptCancelled } from './attempt-cancellation.ts';
import { attestProcView, hostProcessProbe } from './host-processes.ts';
import type { GuestProcessProbe } from './host-processes.ts';
import type { ExecutionInventory, InventoryRecord } from './inventory.ts';

export const SUPERVISOR_ENTRY = '/opt/g5/supervisor.ts';
export const SUPERVISOR_UID = 10001;
export const SLOT_LABEL = 'gogo.v2.g5.slot';
export const ATTEMPT_LABEL = 'gogo.v2.g5.attempt';
const g5Agent = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'g5-agent', 'codex'];
const supervisor = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', SUPERVISOR_ENTRY];
const POLL_MS = 100;
const STALE_POLLS = 3;

// Every deadline comes from bounded configuration.
export const LIMIT_BOUNDS = {
  startMs: [1_000, 120_000], graceMs: [100, 30_000], verifyMs: [1_000, 60_000],
  heartbeatMs: [100, 10_000], runMs: [1_000, 3_600_000],
} as const satisfies Record<string, readonly [number, number]>;
export type Limits = { [K in keyof typeof LIMIT_BOUNDS]: number };
export function boundedLimits(limits: Limits): Limits {
  for (const [key, [low, high]] of Object.entries(LIMIT_BOUNDS)) {
    const value = limits[key as keyof Limits];
    if (!Number.isSafeInteger(value) || value < low || value > high) throw new Error(`execution_limit_out_of_bounds:${key}`);
  }
  return { ...limits };
}

// Host-side descendant inventory, independent of the daemon: processes whose cgroup names the
// container. null means the host process table cannot be observed (then nothing is released).
export type ProcessProbe = (containerId: string) => number | null;
export type LifecycleConfig = {
  image: string; hostId: string; bootId: string; daemonId: string; limits: Limits; processProbe?: ProcessProbe | GuestProcessProbe;
  workspaceLauncher?: Pick<DockerLauncher, 'stageG5' | 'verifyG5Container' | 'recoverG5Credentials'>;
};
export type StartSpec = { tenant: string; argv: readonly string[]; workspace?: {
  root: string; credentialRef: string; worktreeGitLink: string; beginLaunch?(): Promise<void>; assertHeld(): Promise<void>;
  withLaunch?<T>(dispatch: () => T): Promise<T>;
  withHeld<T>(dispatch: () => Promise<T>): Promise<T>;
} };
type Attach = Awaited<ReturnType<DockerClient>>;
export type RunningProcess = { readonly identity: ProcessIdentity; readonly turn: Turn; readonly exited: Promise<Attach> };
export type StartOutcome = { kind: 'busy' } | { kind: 'running'; process: RunningProcess } | { kind: 'ended'; result: StopResult };
type UnavailableUsage = Extract<RawUsage, { source: 'unavailable' }>;
export type Usage = { status: 'reported'; raw: Exclude<RawUsage, UnavailableUsage> }
  | { status: 'pending'; reason: UnavailableUsage['reason'] };
const diagnosticText = z.string().min(1).refine(text => Buffer.byteLength(text) <= 1024 && !hasControl(text));
export const BuilderDiagnosticSchema = z.strictObject({
  finalAssistantMessage: diagnosticText.optional(), lastFailedToolError: diagnosticText.optional(),
}).refine(value => value.finalAssistantMessage !== undefined || value.lastFailedToolError !== undefined);
export type BuilderDiagnostic = z.infer<typeof BuilderDiagnosticSchema>;
export type Finished = { result: StopResult; output: string; stderr: string; usage: Usage; diagnostic?: BuilderDiagnostic };
type CompletionFence = (recordCompletion: () => void) => Promise<void>;

const inspectSchema = z.array(z.object({
  Id: containerIdSchema, Image: imageIdSchema, Name: z.string(),
  Config: z.object({ Labels: z.record(z.string(), z.string()).nullable() }),
  State: z.object({ Pid: z.int().nonnegative(), Running: z.boolean(), ExitCode: z.int(), StartedAt: z.string() }),
})).length(1);
type Inspected = z.infer<typeof inspectSchema>[number];
const neverStartedAt = '0001-01-01T00:00:00Z';
const supervisorState = z.object({
  identity: z.object({
    pid: z.int().positive(), pgid: z.int().positive(), processStart: processStartSchema, bootId: z.uuid(),
  }).nullable(),
  gated: z.boolean(),
  supervisor: z.object({ pid: z.int().positive(), state: z.string().regex(/^[A-Za-z]$/), heartbeat: z.int().positive().nullable() }).nullable(),
  workloadReady: z.boolean(),
});
export type SupervisorState = z.infer<typeof supervisorState>;
const procList = z.array(z.object({ pid: z.int().positive(), ppid: z.int().nonnegative(), pgid: z.int().nonnegative(), start: processStartSchema }));

const secrets = [
  /\bBearer\s+(?:[A-Za-z0-9._~+/-]|\[redacted\])+=*/gi, /\bsk-(?:ant-)?[A-Za-z0-9_-]{8,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g, /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g,
];
// Stored output never carries provider credentials or bearer material.
export function redactOutput(text: string): string {
  return secrets.reduce((value, pattern) => value.replace(pattern, '[redacted]'), redactGithubTokens(text));
}

const controlCharacters = /[\p{Cc}\p{Cf}]/gu;
function hasControl(text: string) {
  return text.search(controlCharacters) !== -1;
}
function diagnosticTextFrom(text: string): string | undefined {
  // Preserve token boundaries on the first pass and catch tokens split by format controls on the second.
  const bytes = Buffer.from(redactOutput(redactOutput(text).replace(controlCharacters, '')).trim());
  let end = Math.min(bytes.length, 1024);
  // Drop the trailing partial UTF-8 character.
  while (end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end--;
  return bytes.subarray(0, end).toString() || undefined;
}

const builderEvent = z.object({
  type: z.literal('item.completed'),
  item: z.object({ type: z.string(), text: z.string().optional(), status: z.string().optional(),
    exit_code: z.int().nullable().optional(), error: z.object({ message: z.string() }).nullable().optional() }),
});
function builderDiagnostic(output: string): BuilderDiagnostic | undefined {
  let finalAssistantMessage: string | undefined;
  let lastFailedToolError: string | undefined;
  for (const line of output.split('\n')) {
    let value: unknown;
    try { value = JSON.parse(line); } catch { continue; }
    const event = builderEvent.safeParse(value);
    if (!event.success) continue;
    const { item } = event.data;
    if (item.type === 'agent_message' && item.text) finalAssistantMessage = item.text;
    if ((item.type === 'mcp_tool_call' || item.type === 'collab_tool_call') && item.status === 'failed' && item.error?.message) {
      lastFailedToolError = item.error.message;
    }
    if (item.type === 'command_execution' && item.exit_code) {
      lastFailedToolError = item.error?.message ?? `Command exited with code ${item.exit_code}`;
    }
  }
  finalAssistantMessage = finalAssistantMessage && diagnosticTextFrom(finalAssistantMessage);
  lastFailedToolError = lastFailedToolError && diagnosticTextFrom(lastFailedToolError);
  if (finalAssistantMessage || lastFailedToolError) return {
    ...(finalAssistantMessage && { finalAssistantMessage }), ...(lastFailedToolError && { lastFailedToolError }),
  };
}

// Reuse the CLI receipt parser: Claude final result and Codex completed-turn usage, or a pending
// reason that 029 settles later.
export function usageFromOutput(provider: ExecutionProvider, output: string, invocationId: string): Usage {
  if (!output) return { status: 'pending', reason: 'not_reported' };
  const { receipt } = readCli(provider === 'codex' ? 'investigator' : 'challenger', output, invocationId);
  return receipt.raw.source === 'unavailable' ? { status: 'pending', reason: receipt.raw.reason } : { status: 'reported', raw: receipt.raw };
}

function now() {
  return new Date().toISOString();
}

export class ProcessLifecycle {
  readonly #limits: Limits;
  readonly #credentialStages = new Map<string, G5CredentialStage>();

  constructor(private readonly docker: DockerClient, private readonly slots: ProviderSlots,
    private readonly inventory: ExecutionInventory, private readonly config: LifecycleConfig) {
    this.#limits = boundedLimits(config.limits);
    imageIdSchema.parse(config.image);
  }

  async #daemon(): Promise<string | null> {
    const result = await this.docker(['info', '--format', '{{.ID}}'], { timeout: this.#limits.verifyMs });
    return result.code === 0 && !result.interrupted ? result.output.trim() : null;
  }

  async #inspect(containerId: string): Promise<Inspected | 'absent' | 'unknown'> {
    const result = await this.docker(['container', 'inspect', containerId], { timeout: this.#limits.verifyMs });
    if (result.code !== null && result.code !== 0 && !result.interrupted && !result.timedOut
        && dockerInspectAbsentOutput(result.output)
        && dockerObjectAbsent(result.stderr, 'container', containerId)) {
      const daemon = await this.#daemon();
      const listed = daemon === this.config.daemonId ? await this.#listed(`id=${containerId}`) : null;
      return listed?.length === 0 ? 'absent' : 'unknown';
    }
    if (result.code !== 0 || result.interrupted) return 'unknown';
    try { return inspectSchema.parse(JSON.parse(result.output))[0] ?? 'unknown'; } catch { return 'unknown'; }
  }

  async #listed(filter: string): Promise<string[] | null> {
    const result = await this.docker(['container', 'ls', '-aq', '--no-trunc', '--filter', filter], { timeout: this.#limits.verifyMs });
    if (result.code !== 0 || result.interrupted || result.timedOut) return null;
    return result.output.split('\n').map(line => line.trim()).filter(Boolean);
  }

  // Kernel-derived supervisor view from a fresh exec. The workload cannot write any of it.
  async state(containerId: string): Promise<SupervisorState | null> {
    const result = await this.docker(['exec', containerId, ...supervisor, 'state'], { timeout: this.#limits.verifyMs });
    if (result.code !== 0 || result.interrupted) return null;
    try { return supervisorState.parse(JSON.parse(result.output)); } catch { return null; }
  }

  async #processes(containerId: string): Promise<ProcessInventory['processes']> {
    const result = await this.docker(['exec', containerId, ...supervisor, 'inventory'], { timeout: this.#limits.verifyMs });
    if (result.code !== 0 || result.interrupted) return [];
    try {
      return procList.parse(JSON.parse(result.output)).filter(entry => entry.pgid > 0).slice(0, 256)
        .map(({ pid, pgid, start }) => ({ pid, pgid, processStart: start }));
    } catch { return []; }
  }

  #write(record: InventoryRecord, change: Partial<InventoryRecord>): InventoryRecord {
    return this.inventory.write({ ...record, ...change, updatedAt: now() });
  }

  #advanceHeld(record: InventoryRecord, change: Partial<InventoryRecord>) {
    return this.slots.withClaimLock(() => {
      const holder = this.slots.read(record.provider);
      const current = this.inventory.read(record.slotNonce);
      if (holder?.nonce !== record.slotNonce || holder.state !== 'held' || current?.phase !== record.phase) {
        throw new Error('stale_provider_turn');
      }
      return this.#write(current, change);
    });
  }

  #turn(record: InventoryRecord): Turn {
    return { provider: record.provider, tenant: record.tenant, request: record.request, nonce: record.slotNonce };
  }

  #observation(record: InventoryRecord, change: Omit<StopObservation, 'attemptId' | 'slotNonce' | 'daemonId'>): StopObservation {
    return { attemptId: record.attemptId, slotNonce: record.slotNonce, daemonId: record.daemonId, ...change };
  }

  // The receipt is durable before the slot is released. A crash between the two leaves a
  // receipt that reconcile uses to finish the release.
  async #release(record: InventoryRecord, result: StopResult, publishReady = record.publishReady): Promise<StopResult> {
    const stopped = this.#write(record, { phase: 'stopped', stop: StopResultSchema.parse(result), ...(publishReady && { publishReady }) });
    if (record.worktreeGitLink && !await this.#cleanupCredentials(record.slotNonce, true)) {
      return this.#quarantine(stopped, 'release_failed', stopped.containerId, stopped.identity);
    }
    const holder = this.slots.read(record.provider);
    if (holder?.nonce === record.slotNonce) this.slots.release(this.#turn(record));
    this.#write(stopped, { phase: 'released' });
    return result;
  }

  #noStartProof(record: InventoryRecord, containerId: string | null): StopResult {
    const observation = this.#observation(record, { containerId, exited: false, removed: true, everStarted: false, exitCode: null, hostProcesses: null });
    return { version: 1, outcome: 'never_started', path: record.path, attemptId: record.attemptId,
      slotNonce: record.slotNonce, observation, evidence: stopEvidence(observation), recordedAt: now() };
  }

  async #neverStarted(record: InventoryRecord, containerId: string | null): Promise<StopResult> {
    const release = () => this.#release(record, this.#noStartProof(record, containerId));
    if (!record.worktreeGitLink) return release();
    const result = await this.inventory.withStopLock(record.slotNonce, release);
    if (!result) throw new Error('execution_stop_busy');
    return result;
  }

  async #quarantine(record: InventoryRecord, reason: StopUnconfirmedReason, containerId: string | null,
    identity: ProcessIdentity | null): Promise<StopResult> {
    let containerState: ProcessInventory['containerState'] = 'unknown';
    let processes: ProcessInventory['processes'] = [];
    if (containerId) {
      const observed = await this.#inspect(containerId).catch(() => 'unknown' as const);
      if (observed === 'absent' || observed === 'unknown') containerState = observed;
      else {
        containerState = observed.State.Running ? 'running' : observed.State.StartedAt === neverStartedAt ? 'created' : 'exited';
        if (observed.State.Running) processes = await this.#processes(containerId);
      }
    }
    const result = StopResultSchema.parse({ version: 1, outcome: 'stop_unconfirmed', path: record.path, attemptId: record.attemptId,
      slotNonce: record.slotNonce, reason, identity, inventory: { containerId, containerState, processes }, recordedAt: now() });
    this.#write(record, { phase: 'quarantined', stop: result, publishReady: false });
    const holder = this.slots.read(record.provider);
    if (holder?.nonce === record.slotNonce && holder.state === 'held') this.slots.quarantine(this.#turn(record));
    return result;
  }

  async #waitExit(containerId: string, ms: number): Promise<Inspected | 'absent' | 'unknown'> {
    const deadline = Date.now() + ms;
    for (;;) {
      const observed = await this.#inspect(containerId);
      if (observed === 'absent' || observed === 'unknown' || !observed.State.Running || Date.now() >= deadline) return observed;
      await delay(POLL_MS);
    }
  }

  async start(admission: Admission, spec: StartSpec, hooks: { afterCreate?: () => Promise<void> } = {}): Promise<StartOutcome> {
    const request = admission.request;
    if (!admission.active() || request.operation !== 'start') throw new Error('execution_not_admitted');
    const { workspace } = spec;
    const launcher = workspace && this.config.workspaceLauncher;
    if (workspace && (!launcher || request.provider !== 'codex' || !admission.check)) {
      throw new Error('workspace_launcher_unavailable');
    }
    const argv = z.array(z.string().min(1).max(workspace ? 24 * 1024 : 4096)).min(1).max(64).parse(spec.argv);
    const nonce = randomUUID();
    const name = `g5-${nonce}`;
    let record: InventoryRecord = {
      version: 1, slotNonce: nonce, phase: 'claimed', path: request.path, provider: request.provider, tenant: spec.tenant,
      request: request.invocationId, attemptId: request.attemptId, invocationId: request.invocationId, sessionId: request.sessionId,
      hostId: this.config.hostId, bootId: this.config.bootId, daemonId: this.config.daemonId, containerName: name,
      containerId: null, identity: null, stop: null, updatedAt: now(), exitObserved: null, startDispatched: false,
      ...(workspace && { worktreeGitLink: workspace.worktreeGitLink }),
    };
    const attempt = {
      scopeId: scopeKey(request.path.scope), attemptId: request.attemptId,
      writeIntent: (issue: number) => {
        this.inventory.assertLegacyAttemptAvailable(request.path, request.attemptId);
        record = withEntryStageSync('inventory.write', () => this.inventory.write({ ...record, issue }));
      },
    };
    const turn = withSlotStage('slots.claim', () =>
      this.slots.claim(request.provider, spec.tenant, request.invocationId, nonce, attempt));
    if (!turn) {
      if (!workspace) return { kind: 'busy' };
      const unstarted = this.#turn(record);
      withSlotStage('slots.recordUnstarted', () => this.slots.recordUnstarted(unstarted, attempt));
      return { kind: 'ended', result: await this.#neverStarted(record, null) };
    }
    if (workspace?.beginLaunch && !await workspace.beginLaunch().then(() => true, () => false)) {
      return { kind: 'ended', result: await this.#neverStarted(record, null) };
    }
    if (await this.#daemon() !== this.config.daemonId) return { kind: 'ended', result: await this.#neverStarted(record, null) };
    // Admission is checked again immediately before each dispatch.
    if (!admission.active()) return { kind: 'ended', result: await this.#neverStarted(record, null) };
    const limits = this.#limits;
    record = this.#advanceHeld(record, { phase: 'intent' });
    let credentials: G5CredentialStage | undefined;
    if (workspace && launcher) {
      try {
        await workspace.assertHeld();
        credentials = await launcher.stageG5(turn, workspace.root, workspace.credentialRef,
          { attemptId: request.attemptId, leaseId: request.leaseId, leaseEpoch: request.leaseEpoch },
          () => workspace.assertHeld(), AbortSignal.timeout(limits.startMs));
        this.#credentialStages.set(nonce, credentials);
        await workspace.assertHeld();
      } catch (error) {
        if ((error instanceof Error && error.message === 'credential_cleanup_unconfirmed')
            || !await this.#cleanupCredentials(nonce)) {
          return { kind: 'ended', result: await this.#quarantine(record, 'release_failed', null, null) };
        }
        return { kind: 'ended', result: await this.#neverStarted(record, null) };
      }
    }
    const { uid, gid } = credentials?.colimaWorktree ? G5_COLIMA_WORKTREE_USER : { uid: SUPERVISOR_UID, gid: SUPERVISOR_UID };
    const user = `${uid}:${gid}`;
    const privateTmpfs = `rw,nosuid,nodev,noexec,uid=${uid},gid=${gid},mode=0700`;
    const tmpfs = { '/run/g5': `${privateTmpfs},size=1m`, '/tmp': 'rw,nosuid,nodev,noexec,size=16m',
      ...(workspace && { '/scratch': `${privateTmpfs},size=256m` }) };
    const command = ['run', '--gate-timeout-ms', String(limits.startMs), '--', ...(workspace ? g5Agent : []), ...argv];
    const workspaceArgs = workspace && credentials ? ['--user', user, '--workdir=/repo',
      '--mount', `type=bind,src=${workspace.root},dst=/repo`, ...credentials.args] : [];
    const expectation = (id: string, running: boolean): ContainerExpectation => ({ id, image: this.config.image, name,
      labels: { [SLOT_LABEL]: nonce, [ATTEMPT_LABEL]: request.attemptId }, user,
      entrypoint: supervisor, command, running, networkMode: 'none', workdir: '/repo', memory: 512 * 1024 * 1024,
      tmpfs, mounts: [{ type: 'bind', source: workspace!.root, destination: '/repo', rw: true }, ...credentials!.mounts] });
    let createDispatched = false;
    const create = () => {
      createDispatched = true;
      const result = this.docker(['create', '--init', '--name', name, '--label', `${SLOT_LABEL}=${nonce}`,
        '--label', `${ATTEMPT_LABEL}=${request.attemptId}`, ...controls, '--memory=512m', '--network=none',
        ...Object.entries(tmpfs).flatMap(([path, options]) => ['--tmpfs', `${path}:${options}`]),
        ...workspaceArgs, this.config.image, ...command], { timeout: limits.verifyMs });
      void result.catch(() => undefined);
      return { result };
    };
    // Fence the dispatch itself. The daemon response can arrive after the transaction releases the Goal.
    const creation = workspace?.withLaunch ? await workspace.withLaunch(create).catch((error: unknown) => {
      if (createDispatched) throw error;
      return null;
    }) : create();
    if (!creation) {
      return { kind: 'ended', result: await this.#cleanupCredentials(nonce)
        ? await this.#neverStarted(record, null) : await this.#quarantine(record, 'release_failed', null, null) };
    }
    const created = await creation.result;
    let containerId = created.code === 0 && !created.interrupted ? containerIdSchema.safeParse(created.output.trim()).data ?? null : null;
    if (!containerId) {
      // Only a daemon create rejection plus an empty lookup rules out a late create.
      const found = await this.#listed(`label=${SLOT_LABEL}=${nonce}`);
      if (found?.length === 0 && created.code === 125 && !created.interrupted && !created.timedOut) {
        return { kind: 'ended', result: await this.#cleanupCredentials(nonce)
          ? await this.#neverStarted(record, null) : await this.#quarantine(record, 'release_failed', null, null) };
      }
      containerId = found?.length === 1 ? containerIdSchema.safeParse(found[0]).data ?? null : null;
      if (!containerId) return { kind: 'ended', result: await this.#quarantine(record, 'create_unknown', null, null) };
    }
    record = this.#advanceHeld(record, { phase: 'created', containerId });
    if (workspace && launcher) {
      const verified = await launcher.verifyG5Container(expectation(containerId, false)).catch(() => false);
      if (!verified) return { kind: 'ended', result: await this.#quarantine(record, 'identity_mismatch', containerId, null) };
      if (!await workspace.assertHeld().then(() => true, () => false)) {
        return { kind: 'ended', result: await this.#removeUnstarted(record, containerId) };
      }
    }
    await hooks.afterCreate?.();
    // Cancellation inside the create/start window reconciles the created container.
    if (!admission.active()) return { kind: 'ended', result: await this.#removeUnstarted(record, containerId) };
    // Durable before dispatch: a restart that finds this phase never assumes the run did not start.
    const start = (id: string) => {
      record = this.#advanceHeld(record, { phase: 'start_dispatched', startDispatched: true });
      const exited = this.docker(['start', '--attach', id], { timeout: limits.runMs + limits.graceMs + 2 * limits.verifyMs });
      void exited.catch(() => undefined);
      return { exited };
    };
    // Do not await the attach while holding the launch fence.
    const started = workspace?.withLaunch ? await workspace.withLaunch(() => start(containerId)).catch((error: unknown) => {
      if (record.startDispatched) throw error;
      return null;
    }) : start(containerId);
    if (!started) return { kind: 'ended', result: await this.#removeUnstarted(record, containerId) };
    const { exited } = started;
    let settled = false;
    void exited.then(result => { settled = !result.interrupted; }, () => {});
    const deadline = Date.now() + limits.startMs;
    let state: SupervisorState | null = null;
    while (Date.now() < deadline && !settled) {
      state = await this.state(containerId);
      if (state?.identity && state.gated) break;
      await delay(POLL_MS);
    }
    if (!state?.identity || !state.gated) {
      await this.docker(['kill', '--signal', 'KILL', containerId], { timeout: limits.verifyMs });
      return { kind: 'ended', result: await this.#quarantine(record, 'readiness_timeout', containerId, null) };
    }
    const observed = await this.#inspect(containerId);
    const candidate = observed === 'absent' || observed === 'unknown' ? null : ProcessIdentitySchema.safeParse({
      version: 1, path: request.path, provider: request.provider, slotNonce: nonce, invocationId: request.invocationId,
      attemptId: request.attemptId, sessionId: request.sessionId, hostId: this.config.hostId, bootId: state.identity.bootId,
      daemonId: this.config.daemonId, containerId, imageId: observed.Image, startedAt: new Date(observed.State.StartedAt).toISOString(),
      pid: state.identity.pid, pgid: state.identity.pgid, processStart: state.identity.processStart,
    }).data;
    if (!candidate || observed === 'absent' || observed === 'unknown' || candidate.bootId !== this.config.bootId
        || observed.Image !== this.config.image || observed.Config.Labels?.[SLOT_LABEL] !== nonce) {
      await this.docker(['kill', '--signal', 'KILL', containerId], { timeout: limits.verifyMs });
      return { kind: 'ended', result: await this.#quarantine(record, 'identity_mismatch', containerId, candidate ?? null) };
    }
    // The identity is durable before the gate opens; the workload has not run a single instruction.
    const probe = this.config.processProbe;
    const procView = typeof probe === 'function' ? null : probe
      ? probe.attest(containerId, observed.State.Pid) : attestProcView(containerId, observed.State.Pid, candidate.bootId);
    record = this.#advanceHeld(record, { phase: 'running', identity: candidate, ...(procView && { procView }) });
    if (typeof probe !== 'function' && !procView) return { kind: 'ended', result: await this.#terminate(record, candidate, 'TERM') };
    if (!admission.active() || (launcher && !await launcher.verifyG5Container(expectation(containerId, true)).catch(() => false))) {
      return { kind: 'ended', result: await this.#terminate(record, candidate, 'TERM') };
    }
    // Keep the workspace release deadline within the database's idle transaction timeout.
    const releaseTimeout = workspace ? Math.min(limits.verifyMs, 5_000) : limits.verifyMs;
    const release = () => admission.active()
      ? this.docker(['exec', containerId, ...supervisor, 'release', String(candidate.pgid), candidate.processStart],
        { timeout: releaseTimeout })
      : Promise.resolve(null);
    const released = workspace ? await workspace.withHeld(release).catch((error: unknown) => {
      if (error instanceof WorkflowProjectionLag) record = this.#advanceHeld(record, { gateProjectionLag: true });
      return null;
    }) : await release();
    if (!released || released.code !== 0 || released.interrupted) {
      return { kind: 'ended', result: await this.#terminate(record, candidate, 'TERM') };
    }
    return { kind: 'running', process: { identity: candidate, turn, exited } };
  }

  async #cleanupCredentials(nonce: string, recover = false): Promise<boolean> {
    const stage = this.#credentialStages.get(nonce);
    if (!stage) {
      return !recover || await this.config.workspaceLauncher?.recoverG5Credentials(nonce).catch(() => false) === true;
    }
    const clean = await stage.cleanup().catch(() => false);
    if (clean) this.#credentialStages.delete(nonce);
    return clean;
  }

  async #removeUnstarted(record: InventoryRecord, containerId: string): Promise<StopResult> {
    // Claim removal under the same lock as start dispatch. An inspect from before that
    // transition cannot prove that a later start never reached the daemon.
    record = this.slots.withClaimLock(() => {
      const latest = this.inventory.read(record.slotNonce);
      if (!latest) throw new Error('execution_inventory_missing');
      if (latest.startDispatched || (latest.stop && latest.stop.outcome !== 'stop_unconfirmed')) return latest;
      return this.#write(latest, { phase: 'removing_unstarted', containerId });
    });
    if (record.stop && record.stop.outcome !== 'stop_unconfirmed') return this.#release(record, record.stop);
    if (record.identity) return this.#terminate(record, record.identity, 'TERM');
    if (record.startDispatched) return this.#quarantine(record, 'start_unknown', containerId, null);
    const observed = await this.#inspect(containerId);
    if (observed === 'unknown') return this.#quarantine(record, 'daemon_unavailable', containerId, null);
    if (observed === 'absent') {
      return this.#neverStarted(record, containerId);
    }
    if (observed.Config.Labels?.[SLOT_LABEL] !== record.slotNonce) return this.#quarantine(record, 'identity_mismatch', containerId, null);
    // Started without a recorded identity stays quarantined (Revision 2, Q1).
    if (observed.State.StartedAt !== neverStartedAt) return this.#quarantine(record, 'start_unknown', containerId, null);
    const removed = await this.docker(['container', 'rm', containerId], { timeout: this.#limits.verifyMs });
    const listed = await this.#listed(`id=${containerId}`);
    if (removed.code !== 0 || removed.interrupted || listed?.length !== 0) return this.#quarantine(record, 'removal_unconfirmed', containerId, null);
    return this.#neverStarted(record, containerId);
  }

  // Stop protocol: the caller's identity must equal the durable record; verify daemon and
  // containment identity, signal the matched group, escalate to a containment kill after the grace
  // period, require exit readback of the same container, removal readback and an empty host
  // process inventory before the receipt and release.
  async #terminate(record: InventoryRecord, identity: ProcessIdentity, first: 'INT' | 'TERM', completed = false,
    withCompletion?: CompletionFence, usage?: NonNullable<InventoryRecord['exitObserved']>['usage']): Promise<StopResult> {
    if (!record.worktreeGitLink) return this.#terminateHeld(record, identity, first, completed);
    const result = await this.inventory.withStopLock(record.slotNonce,
      () => this.#terminateHeld(this.#record(identity), identity, first, completed, withCompletion, usage));
    if (!result) throw new Error('execution_stop_busy');
    return result;
  }

  async #terminateHeld(record: InventoryRecord, identity: ProcessIdentity, first: 'INT' | 'TERM',
    completed: boolean, withCompletion?: CompletionFence, usage?: NonNullable<InventoryRecord['exitObserved']>['usage']): Promise<StopResult> {
    const limits = this.#limits;
    if (!record.identity || canonicalDigest(record.identity) !== canonicalDigest(identity)) {
      return this.#quarantine(record, 'identity_mismatch', identity.containerId, identity);
    }
    if (record.stop?.outcome === 'verified_stopped' && canonicalDigest(record.stop.identity) === canonicalDigest(identity)) {
      return record.phase === 'released' ? record.stop : this.#release(record, record.stop);
    }
    const daemon = await this.#daemon();
    if (daemon === null) return this.#quarantine(record, 'daemon_unavailable', identity.containerId, identity);
    if (daemon !== identity.daemonId || daemon !== record.daemonId || daemon !== this.config.daemonId) {
      return this.#quarantine(record, 'daemon_mismatch', identity.containerId, identity);
    }
    const id = identity.containerId;
    let observed = await this.#inspect(id);
    if (observed === 'unknown') return this.#quarantine(record, 'daemon_unavailable', id, identity);
    const history = record.exitObserved?.signals;
    // A legacy exit observation cannot attest which signals were sent before the restart.
    if (record.exitObserved && !history) return this.#quarantine(record, 'signal_unconfirmed', id, identity);
    let requestedSignal: 'none' | 'INT' | 'TERM' = history?.requestedSignal ?? 'none';
    let signalDelivery: 'not_requested' | 'confirmed' | 'group_gone' | 'unconfirmed' = history?.signalDelivery ?? 'not_requested';
    let killed = history?.killed ?? false;
    if (observed === 'absent') {
      // Absence proves nothing unless this record already holds exit readback of the same container.
      if (record.exitObserved?.containerId !== id) return this.#quarantine(record, 'exit_unconfirmed', id, identity);
    } else {
      if (observed.Id !== id || observed.Image !== identity.imageId || observed.Config.Labels?.[SLOT_LABEL] !== identity.slotNonce
          || observed.Config.Labels[ATTEMPT_LABEL] !== identity.attemptId
          || new Date(observed.State.StartedAt).toISOString() !== identity.startedAt) {
        return this.#quarantine(record, 'identity_mismatch', id, identity);
      }
      if (observed.State.Running) {
        if (!record.procView && !this.config.processProbe) {
          const procView = attestProcView(id, observed.State.Pid, identity.bootId);
          if (procView) record = this.#write(record, { procView });
        }
        requestedSignal = first;
        const sent = await this.docker(['exec', id, ...supervisor, 'signal', first, String(identity.pgid), identity.processStart],
          { timeout: limits.verifyMs });
        // Never signal a reused PID or a foreign group. 4 = the group is already gone.
        if (sent.code === 3 && !sent.interrupted) return this.#quarantine(record, 'identity_mismatch', id, identity);
        signalDelivery = sent.interrupted ? 'unconfirmed' : sent.code === 0 ? 'confirmed' : sent.code === 4 ? 'group_gone' : 'unconfirmed';
        observed = await this.#waitExit(id, limits.graceMs);
        // An exec can lose its result when the signalled run ends the container under it. Only
        // exit readback clears that; a running or unreadable container stays quarantined.
        if (signalDelivery === 'unconfirmed' && (observed === 'unknown' || observed === 'absent' || observed.State.Running)) {
          return this.#quarantine(record, 'signal_unconfirmed', id, identity);
        }
        if (observed !== 'absent' && observed !== 'unknown' && observed.State.Running) {
          await this.docker(['kill', '--signal', 'KILL', id], { timeout: limits.verifyMs });
          killed = true;
          observed = await this.#waitExit(id, limits.verifyMs);
        }
      }
      if (observed === 'absent' || observed === 'unknown' || observed.State.Running || observed.Id !== id) {
        return this.#quarantine(record, 'exit_unconfirmed', id, identity);
      }
      const exitCode = observed.State.ExitCode >= 0 && observed.State.ExitCode <= 255 ? observed.State.ExitCode : 255;
      const previousExit = record.exitObserved?.containerId === id ? record.exitObserved : undefined;
      const previousCompletion = previousExit?.publishReady;
      const metering = previousExit?.usage ?? (requestedSignal === 'none' || usage?.source === 'unavailable' ? usage : undefined);
      const publishReady = record.worktreeGitLink && (completed || previousCompletion) && requestedSignal === 'none' && exitCode === 0;
      const recordExit = () => {
        record = this.#write(record, { phase: 'exited', exitObserved: {
          containerId: id, exitCode, signals: { requestedSignal, signalDelivery, killed },
          ...(metering && { usage: metering }), ...(publishReady && { publishReady: true }) } });
      };
      if (publishReady && !previousCompletion && withCompletion) await withCompletion(recordExit);
      else recordExit();
      const removed = await this.docker(['container', 'rm', '--force', id], { timeout: limits.verifyMs });
      if (removed.code !== 0 || removed.interrupted) return this.#quarantine(record, 'removal_unconfirmed', id, identity);
    }
    const listed = await this.#listed(`id=${id}`);
    if (listed?.length !== 0) return this.#quarantine(record, 'removal_unconfirmed', id, identity);
    const probe = this.config.processProbe;
    const hostProcesses = typeof probe === 'function' ? probe(id) : probe
      ? (record.procView ? probe.count(id, record.procView) : null) : hostProcessProbe(id, record.procView, identity.bootId);
    if (hostProcesses === null) return this.#quarantine(record, 'descendants_unobservable', id, identity);
    if (hostProcesses > 0) return this.#quarantine(record, 'descendants_remaining', id, identity);
    const observation = this.#observation(record, { containerId: id, exited: true, removed: true, everStarted: true,
      exitCode: record.exitObserved?.exitCode ?? null, hostProcesses });
    return this.#release(record, { version: 1, outcome: 'verified_stopped', identity, requestedSignal, signalDelivery, killed,
      observation, evidence: stopEvidence(observation), recordedAt: now() },
    record.exitObserved?.publishReady);
  }

  #record(identity: ProcessIdentity): InventoryRecord {
    const record = this.inventory.read(identity.slotNonce);
    if (!record) throw new Error('execution_inventory_missing');
    return record;
  }

  stop(running: RunningProcess, first: 'INT' | 'TERM' = 'TERM', reason?: UnavailableUsage['reason']): Promise<StopResult> {
    return this.#terminate(this.#record(running.identity), running.identity, first, false, undefined,
      reason ? { source: 'unavailable', reason } : undefined);
  }

  // Operator or fault-injection path: an identity is acted on only when it equals the durable
  // record for its slot nonce.
  stopIdentity(identity: ProcessIdentity, first: 'INT' | 'TERM' = 'TERM'): Promise<StopResult> {
    return this.#terminate(this.#record(identity), identity, first);
  }

  // Natural completion: the attach client exiting is not proof, so the full stop protocol applies.
  async finish(running: RunningProcess, withCompletion?: CompletionFence): Promise<Finished> {
    const attach = await running.exited;
    const output = attach.interrupted ? '' : attach.output;
    const usage: Usage = attach.interrupted ? { status: 'pending', reason: 'lost_response' }
      : usageFromOutput(running.identity.provider, output, running.identity.invocationId);
    const raw = usage.status === 'pending' ? { source: 'unavailable' as const, reason: usage.reason } : usage.raw;
    const result = await this.#terminate(this.#record(running.identity), running.identity, 'TERM',
      !attach.interrupted && attach.code === 0, withCompletion,
      raw.source === 'codex_turn_completed' || raw.source === 'unavailable' ? raw : undefined);
    const diagnostic = running.identity.provider === 'codex' ? builderDiagnostic(output) : undefined;
    return { result, output: redactOutput(output), stderr: redactOutput(attach.interrupted ? '' : attach.stderr ?? ''), usage,
      ...(diagnostic && { diagnostic }) };
  }

  // Liveness and run deadline supervision. A supervisor the kernel reports stopped or missing for
  // several polls, the deadline or cancellation stops the run.
  async supervise(running: RunningProcess, cancel?: AbortSignal, readCancellation?: () => Promise<boolean>,
    withCompletion?: CompletionFence): Promise<Finished | { result: StopResult; trigger: 'cancel' | 'deadline' | 'heartbeat' }> {
    let settled = false;
    void running.exited.then(result => { settled = !result.interrupted; }, () => {});
    const deadline = Date.parse(running.identity.startedAt) + this.#limits.runMs;
    let stale = 0;
    let cancellationReadFailures = 0;
    let lastBeat = 0;
    for (;;) {
      let cancelled: boolean | undefined;
      try {
        cancelled = await readCancellation?.();
        cancellationReadFailures = 0;
      } catch {
        cancellationReadFailures++;
      }
      if (cancel?.aborted || cancelled === true) return { result: await this.stop(running, 'TERM', 'pending_reconciliation'), trigger: 'cancel' };
      if (cancellationReadFailures >= STALE_POLLS) return { result: await this.stop(running), trigger: 'heartbeat' };
      if (settled) {
        if (cancellationReadFailures > 0) {
          await delay(this.#limits.heartbeatMs);
          continue;
        }
        try { return await this.finish(running, withCompletion); } catch (error) {
          if (!(error instanceof AttemptCancelled)) throw error;
          return { result: await this.stop(running, 'TERM', 'pending_reconciliation'), trigger: 'cancel' };
        }
      }
      if (Date.now() > deadline) return { result: await this.stop(running), trigger: 'deadline' };
      const state = await this.state(running.identity.containerId);
      const beat = state?.supervisor?.heartbeat;
      if (beat != null && beat > lastBeat) {
        lastBeat = beat;
        stale = 0;
      } else stale++;
      if (stale >= STALE_POLLS && !settled) return { result: await this.stop(running), trigger: 'heartbeat' };
      await delay(this.#limits.heartbeatMs);
    }
  }

  async reconcileCancelled(nonce: string): Promise<void> {
    await this.inventory.withStopLock(nonce, async () => {
      const record = this.inventory.read(nonce);
      if (record?.phase !== 'running' || !record.identity || record.hostId !== this.config.hostId
          || record.bootId !== this.config.bootId || record.daemonId !== this.config.daemonId) return;
      await this.#terminateHeld(record, record.identity, 'TERM', false);
    });
  }

  async reconcileFinished(nonce: string): Promise<void> {
    await this.inventory.withStopLock(nonce, async () => {
      const record = this.inventory.read(nonce);
      if (!record || (record.phase !== 'stopped' && record.phase !== 'exited') || record.hostId !== this.config.hostId
          || record.bootId !== this.config.bootId || record.daemonId !== this.config.daemonId
          || await this.#daemon() !== this.config.daemonId) return;
      if (record.phase === 'stopped' && record.stop && record.stop.outcome !== 'stop_unconfirmed') {
        await this.#release(record, record.stop);
      }
      if (record.phase === 'exited' && record.identity) await this.#terminateHeld(record, record.identity, 'TERM', false);
    });
  }

  // Restart: only an exact host/boot/daemon match, confirmed against the live daemon, is
  // reconciled here, and only stop proof releases. A running record gets the full stop protocol.
  async reconcile(): Promise<{ slotNonce: string; outcome: StopResult['outcome'] | 'skipped' }[]> {
    const outcomes: { slotNonce: string; outcome: StopResult['outcome'] | 'skipped' }[] = [];
    const live = await this.#daemon();
    for (const stored of this.inventory.list()) {
      if (stored.phase === 'released') continue;
      const record = stored;
      if (record.hostId !== this.config.hostId || record.bootId !== this.config.bootId || record.daemonId !== this.config.daemonId
          || live !== this.config.daemonId) {
        outcomes.push({ slotNonce: record.slotNonce, outcome: 'skipped' });
        continue;
      }
      let result: StopResult;
      if (record.stop && record.stop.outcome !== 'stop_unconfirmed') result = await this.#release(record, record.stop);
      else if (record.phase === 'claimed') {
        const stopped = this.slots.withClaimLock(() => {
          if (this.inventory.read(record.slotNonce)?.phase !== 'claimed') return null;
          return this.#write(record, { phase: 'stopped', stop: this.#noStartProof(record, null) });
        });
        if (!stopped?.stop) continue;
        result = await this.#release(stopped, stopped.stop);
      } else if (record.identity) result = await this.#terminate(record, record.identity, 'TERM');
      else {
        let containerId = record.containerId;
        if (!containerId) {
          const found = await this.#listed(`label=${SLOT_LABEL}=${record.slotNonce}`);
          containerId = found?.length === 1 ? containerIdSchema.safeParse(found[0]).data ?? null : null;
        }
        result = containerId ? await this.#removeUnstarted(record, containerId)
          : await this.#quarantine(record, 'create_unknown', null, null);
      }
      outcomes.push({ slotNonce: record.slotNonce, outcome: result.outcome });
    }
    return outcomes;
  }
}
