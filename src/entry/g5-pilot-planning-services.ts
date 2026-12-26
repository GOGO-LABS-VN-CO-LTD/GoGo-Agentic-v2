import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { lstat, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { digest, id, samePlan } from '../contracts/scope.ts';
import type { Product } from '../contracts/scope.ts';
import { dockerClient, DockerLauncher } from '../launcher/docker.ts';
import { exactPath } from '../launcher/snapshot.ts';
import { loadRouteRegistry } from '../reasoning/routes.ts';
import { ArtifactEncryption } from '../persistence/brain.ts';
import { configurePilotPlanning, permitted, requirePilot } from './g5-pilot-dispatch-config.ts';
import type { PilotCustodyHost } from './g5-pilot-dispatch-config.ts';
import { PilotCriticUnavailable } from './g5-pilot-critique.ts';
import { g5PilotRuntimeHome } from './execution-config.ts';
import { readPilotExecutionDaemon } from './g5-pilot-execution-probe.ts';
import { createPilotPlanning, pilotOwnerGateIdentity, pilotOwnerGateOpen, readPilotOpenRouterKey } from './g5-pilot-planning.ts';

const image = z.string().regex(/^(?:sha256:[a-f0-9]{64}|[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64})$/u);
const runtimeSettings = z.object({
  G5_PILOT_COLIMA_BINARY: z.string().min(1),
  G5_PILOT_DOCKER_BINARY: z.string().min(1),
  G5_PILOT_CRITIC_DAEMON: z.string().min(1),
  G5_PILOT_CRITIC_IMAGE: image,
  G5_PILOT_EGRESS_IMAGE: image,
  G5_PILOT_EGRESS_PREFIX: z.string().regex(/^[a-z][a-z0-9-]{2,40}$/u),
  G5_DAEMON_ID: z.string().min(1),
});

const settings = runtimeSettings.extend({
  G5_PILOT_GATE_FILE: z.string().min(1).optional(),
  G5_PILOT_OPENROUTER_KEY: z.string().min(1),
  G5_PILOT_CLAUDE_TOKEN: z.string().min(1),
  G5_PILOT_ARTIFACT_KEY: z.string().min(1),
  G5_PILOT_ARTIFACT_KEY_ID: id,
  G5_PILOT_WINDOW: id.optional(),
  G5_PILOT_COST_CENTER: id,
  G5_PILOT_BILLING_ACCOUNT: id,
  G5_PILOT_CRITIC_SKILL: digest,
});

type CriticCustody = Pick<PilotCustodyHost, 'tenantRoot' | 'worktreeRoot' | 'repository'>;

export async function createPilotCriticRuntime(scope: Product, custody: CriticCustody,
  credential: { tokenFile: string; mode?: 'canary' }) {
  const config = runtimeSettings.parse(process.env);
  const homedir = g5PilotRuntimeHome();
  requirePilot(config.G5_PILOT_CRITIC_DAEMON !== config.G5_DAEMON_ID, 'pilot_critic_runtime');
  const profile = join(homedir, '.colima', 'g5rt');
  const socket = join(profile, 'docker.sock');
  const colima = await realpath(config.G5_PILOT_COLIMA_BINARY);
  const release = fileURLToPath(new URL('../..', import.meta.url));
  const forbidden = await Promise.all([release, process.cwd(), custody.tenantRoot, custody.worktreeRoot, custody.repository]
    .map(path => realpath(path)));
  const checkRuntime = async (signal: AbortSignal) => {
    await exactPath(profile);
    await exactPath(socket);
    const [directory, endpoint] = await Promise.all([lstat(profile), lstat(socket)]);
    const uid = process.getuid?.();
    requirePilot(directory.isDirectory() && directory.uid === uid && (directory.mode & 0o7777) === 0o700
      && endpoint.isSocket() && endpoint.uid === uid, 'pilot_critic_runtime');
    const stdout = await new Promise<string>((resolve, reject) => {
      execFile(colima, ['ssh', '--profile', 'g5rt', '--', 'cat', '/proc/self/mountinfo'], {
        env: { HOME: homedir, PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin' }, signal, timeout: 3500, maxBuffer: 65_536,
      }, (error, output) => error ? reject(new Error('pilot_critic_runtime')) : resolve(output));
    });
    const mounts = stdout.trim().split('\n').map(line => line.split(' - ')[1]?.split(' ')[0]);
    requirePilot(mounts.length > 1 && mounts.every(type => type && !/^(?:virtiofs|9p|fuse(?:\.|$))/u.test(type)),
      'pilot_critic_runtime');
  };
  const dockerBinary = await realpath(config.G5_PILOT_DOCKER_BINARY);
  const docker = dockerClient(dockerBinary, 'unix://' + socket);
  let launcher: DockerLauncher | undefined;
  const launcherFor = () => {
    try {
      return launcher ??= new DockerLauncher(docker, {
        operatorHome: homedir, daemonId: config.G5_PILOT_CRITIC_DAEMON,
        image: config.G5_PILOT_CRITIC_IMAGE, egressImage: config.G5_PILOT_EGRESS_IMAGE,
        egressPrefix: config.G5_PILOT_EGRESS_PREFIX, credentialState: join(profile, 'g5-pilot-credentials'),
        pilotCritic: { tenant: canonicalDigest(scope), tokenFile: credential.tokenFile, forbiddenRoots: forbidden,
          ...(credential.mode && { mode: credential.mode }) },
      });
    } catch (error) {
      if (error instanceof Error && error.message === 'credential_state_locked') throw new PilotCriticUnavailable('provider_busy');
      throw error;
    }
  };
  const reconcile = async (signal: AbortSignal) => {
    await checkRuntime(signal);
    const runtime = launcherFor();
    const pending = await runtime.reconcile(() => true);
    if (!pending.every(record => record.released)) throw new PilotCriticUnavailable('provider_quarantined');
    return runtime;
  };
  return { dockerBinary, forbidden, profile, reconcile };
}

configurePilotPlanning(host => permitted('planning_services', async () => {
  const config = settings.parse(process.env);
  const custody = host.custody;
  requirePilot(custody, 'pilot_critic_runtime');
  const { dockerBinary, forbidden, profile, reconcile } = await createPilotCriticRuntime(host.scope, custody,
    { tokenFile: config.G5_PILOT_CLAUDE_TOKEN });
  const gate = config.G5_PILOT_GATE_FILE;
  const enabled = async () => Boolean(gate && await pilotOwnerGateOpen(gate, forbidden).catch(() => false));
  // Same file, forbidden roots and custody checks as `enabled`; only a positive `closed` read counts, a custody failure
  // throws, and the identity lets the renewal probe prove the gate stayed the same file and bytes around its reads.
  const planningGate = async () => {
    requirePilot(gate, 'planning_gate_reader');
    const { state, identity } = await pilotOwnerGateIdentity(gate, forbidden);
    return { closed: state === 'closed', identity };
  };
  const keyId = config.G5_PILOT_ARTIFACT_KEY_ID;
  const encryption = new ArtifactEncryption(async requested => {
    if (requested !== keyId) return undefined;
    const encoded = await readPilotOpenRouterKey(config.G5_PILOT_ARTIFACT_KEY, forbidden);
    const bytes = Buffer.from(encoded, 'base64url');
    return bytes.length === 32 && bytes.toString('base64url') === encoded ? bytes : undefined;
  });
  return createPilotPlanning(host, {
    routes: loadRouteRegistry(), artifactPool: await custody.provision(), encryption, keyId, ...(config.G5_PILOT_WINDOW && { window: config.G5_PILOT_WINDOW }),
    costCenterId: config.G5_PILOT_COST_CENTER, billingAccountId: config.G5_PILOT_BILLING_ACCOUNT,
    skillDigest: config.G5_PILOT_CRITIC_SKILL, credentialFile: config.G5_PILOT_OPENROUTER_KEY,
    forbiddenCredentialRoots: forbidden, enabled, planningGate,
    async executionReady(plan) {
      const route = await host.readExecutionRoute?.(plan);
      if (!route || route.environmentId !== host.environmentId || route.daemonId !== config.G5_DAEMON_ID
          || !samePlan(route.path, plan.path)
          || route.planDigest !== planDigest(plan) || route.scopeEpoch !== plan.scopeEpoch
          || !plan.tasks.some(task => task.path.taskId === route.taskId
            && !plan.planning.replan?.carried.some(proof => proof.path.taskId === route.taskId))) return 'blocked';
      if (await readPilotExecutionDaemon(dockerBinary) !== route.daemonId) return 'blocked';
      return route.busy ? 'queued' : 'eligible';
    },
    effectiveConfig: window => Promise.resolve({ config: { ...config, G5_PILOT_WINDOW: window }, profile }),
    critic: {
      enabled,
      notify: event => custody.notify(event),
      async reconcile(signal) { await reconcile(signal); },
      async prepare(context, request, prompt, signal) {
        const runtime = await reconcile(signal);
        return runtime.prepare({ provider: 'claude', tenant: canonicalDigest(context.principal.scope),
          request: request.turnId, nonce: randomUUID() }, 'challenger', '', prompt, signal, request.route);
      },
    },
  });
}));
