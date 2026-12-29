import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Client } from '@temporalio/client';
import { NativeConnection, Worker } from '@temporalio/worker';
import type { Goal } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import type { CommandAuthority } from '../persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { GoalIngress } from '../temporal/ingress.ts';
import { GoalOrder } from '../temporal/store.ts';
import { goalWorkerOptions, runGoalWorkers } from '../temporal/worker.ts';
import { telegramIntakeArtifact } from '../planning/telegram-intake-evidence.ts';
import { directIntakeProvisioner } from '../context/direct-intake.ts';
import { telegramOnce } from './telegram.ts';
import type { TelegramOnceConfig } from './telegram-config.ts';
import type { TelegramProductionDoctorHost } from './telegram-production-doctor.ts';
import { doctorTelegramProduction, openTelegramProductionHost, telegramProductionDoctorCodes } from './telegram-production-doctor.ts';
import { telegramProductionDeployment } from './telegram-production-config.ts';
import type { TelegramProductionDeployment, TelegramProductionHost } from './telegram-production-config.ts';
import { createTelegramProductionLane, telegramProductionDisabled } from './telegram-production-lane.ts';
import type { TelegramProductionLane } from './telegram-production-lane.ts';

const disabled = (code: string) => (): Promise<never> => Promise.reject(new Error(code));

// TGP-P1 (#574): the production composition of one bot's poll lane. Intake (#564) commits Goal, logical Run and
// Topic binding; GoalIngress.wake starts exactly that workflow; the lane serves bound Goal Topics and relays every
// committed Goal that is behind its workflow. Decisions, critique attestation and reservation open in P2+.
export function telegramProductionOnceConfig(host: TelegramProductionHost,
  deployment: { control: Pick<TelegramProductionDeployment['control'], 'goalArtifacts' | 'intakeKeyId' | 'intakeReaders'> },
  client: Client = host.client): TelegramOnceConfig {
  return telegramProductionLanes(host, deployment, client).once;
}

// The poll configuration and the lane it serves bound Topics with; the lane's relay runs on its own timer.
export function telegramProductionLanes(host: TelegramProductionHost,
  deployment: { control: Pick<TelegramProductionDeployment['control'], 'goalArtifacts' | 'intakeKeyId' | 'intakeReaders'> },
  client: Client = host.client): { once: TelegramOnceConfig; lane: TelegramProductionLane } {
  const { config, route, bot, pool, journal } = host;
  const product = config.scope;
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy, telegramProduct: product };
  const grant = host.grant;
  // TGP-P1b: a Telegram request carries no attachment; the create seals the Owner's request itself as the Goal's
  // direct evidence, with its exact digest, so the planner and critic cite it without any Brain retrieval. `resolve`
  // only builds the manifest; after the create commits, the trusted provisioner writes the lineage, the commissioned
  // readers' ACLs, the binding and the `direct` origin in one transaction.
  const { goalArtifacts, intakeKeyId, intakeReaders } = deployment.control;
  const intake = { ...goalArtifacts,
    resolve: (_context: TenantContext, goal: Goal) => Promise.resolve([telegramIntakeArtifact(goal, route, intakeKeyId)]),
    provision: directIntakeProvisioner(goalArtifacts.pool, goalArtifacts.encryption, intakeReaders) };
  const authority: CommandAuthority = { reviewTelegramProduct: product,
    resolvePlanDigests: disabled(telegramProductionDisabled.decisions), resolveDecision: disabled(telegramProductionDisabled.decisions),
    resolveReplan: disabled(telegramProductionDisabled.decisions), verifyReviewTopic: () => Promise.resolve(false) };
  const principals = new PrincipalBroker(pool, journal, policyDeployment, (sender: NonNullable<TenantContext['telegram']>) =>
    Promise.resolve({ channel: 'gogo_telegram', externalId: sender.userId, sessionId: config.senderSessionId, telegram: sender }), product);
  const policy = { gate: new PolicyGate(principals), grant };
  const ingress = new GoalIngress(principals.transactions, new Commands(principals.transactions, policy, intake, authority),
    client, config.environmentId, policy, { planning: 'claimed' });
  const gate = { gate: () => host.gate(), verifyBot: () => host.verifyBot() };
  const once: TelegramOnceConfig = {
    pool, journal, bot, deployment: policyDeployment, senderSessionId: config.senderSessionId, pollOperator: host.pollOperator,
    host: { ...gate, intakeRoute: route }, authority, grant, intake, transportForBot: () => host.transport,
    wake: (context: TenantContext, path: GoalPath) => ingress.wake(context, path),
  };
  const lane = createTelegramProductionLane(once, route);
  return { once: { ...once, host: { ...gate, intakeRoute: route, bound: lane } }, lane };
}

// The long-lived worker of this process: control (workflows + control activities), on the profile's own namespace and
// queues. Planning and authority ports come from the installation module, never from this entry. I6d slice 5: reasoning
// runs as its own process, the standalone reasoning worker entry under `telegram-reasoning-preload.ts`; I6d 5b-1: from
// its own loader of the same commissioned config, which checks its environment, Product and policy against that config.
// This entry composes no reasoning worker, holds no Brain port and requires only the public reasoning commission.
export async function createTelegramProductionWorkers(host: TelegramProductionHost, deployment: TelegramProductionDeployment,
  connection: NativeConnection) {
  const { config, pool, journal } = host;
  const { control } = deployment;
  if (!config.reasoning) throw new Error('telegram_production_isolation');
  const ports: [object, string[]][] = [[control, ['verifyWorker', 'grant', 'notifyWorkflow']],
    [control.commands, ['resolvePlanDigests', 'resolveDecision', 'resolveReplan']],
    [control.goalArtifacts.encryption, ['seal']], [control.goalArtifacts, ['resolve']]];
  for (const [owner, names] of ports) {
    const missing = names.find(name => typeof (owner as Record<string, unknown>)[name] !== 'function');
    if (missing) throw new Error(`telegram_production_port_required:${missing}`);
  }
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
  const service = new PrincipalBroker(pool, journal, policyDeployment, control.verifyWorker);
  const context = await service.resolve(control.workerCredential, config.scope);
  if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('telegram_production_worker_identity');
  const commands = new Commands(service.transactions, { gate: new PolicyGate(service), grant: control.grant },
    control.goalArtifacts, control.commands);
  const order = new GoalOrder(service.transactions, context, config.scope, commands);
  const { namespace, controlBuildId, identity } = config.temporal;
  const controlWorker = await Worker.create(goalWorkerOptions({ connection, namespace, environmentId: config.environmentId,
    scope: config.scope, buildId: controlBuildId, order, identity: identity && identity + '-control', notifyWorkflow: control.notifyWorkflow }));
  return [controlWorker] as const;
}

const pollCodes = new Set(['telegram_poll_busy', 'telegram_gate_closed', 'telegram_reply_unconfirmed', 'telegram_poll_response_unresolved',
  'telegram_poll_rejected', 'telegram_poll_conflict', 'telegram_https_unresolved', 'telegram_delivery_unknown', 'telegram_reply_rejected']);

// One poll at a time on the bot lease; a failed poll keeps its cursor and is retried after the interval.
export async function pollTelegramProduction(config: TelegramOnceConfig, intervalMs: number, signal: AbortSignal,
  report: (line: object) => void) {
  while (!signal.aborted) {
    try {
      const result = await telegramOnce(config);
      report({ status: result.status, offset: result.offset,
        dispositions: result.dispositions.map(({ updateId, disposition }) => ({ updateId, disposition })) });
    } catch (error) {
      const code = error instanceof Error && (pollCodes.has(error.message) || error.message.startsWith('telegram_'))
        ? error.message : 'telegram_production_poll_failed';
      report({ status: 'blocked', code });
      // Lost lane identity is not transient: stop and let the supervisor and the doctor decide.
      if (code === 'telegram_poll_cursor_conflict' || code === 'telegram_host_route_lost' || code === 'telegram_intake_bot_bound'
          || code === 'telegram_bot_identity') throw error;
    }
    await delay(intervalMs, undefined, { signal }).catch(() => undefined);
  }
}

// The wake relay on its own timer: it never waits for a Telegram batch and never holds the bot's poll lease, so a
// failing getUpdates or a stuck reply cursor cannot keep a committed Goal from its workflow.
export async function relayTelegramProduction(lane: Pick<TelegramProductionLane, 'relay'>, intervalMs: number, signal: AbortSignal,
  report: (line: object) => void) {
  while (!signal.aborted) {
    try {
      const pass = await lane.relay();
      if (pass.woken) report({ status: 'relayed', ...pass });
    } catch (error) {
      const code = error instanceof Error && error.message.startsWith('telegram_') ? error.message : 'telegram_production_relay_failed';
      report({ status: 'blocked', code });
      if (code === 'telegram_host_route_lost' || code === 'telegram_intake_bot_bound') throw error;
    }
    await delay(intervalMs, undefined, { signal }).catch(() => undefined);
  }
}

// I6d 5b-1 (tgp1b-i6d5b-shape.md §4): ingress stays closed until both service identities pass readiness. The reasoning
// process proves its readiness at its own startup; this release has no channel that carries that result to this process
// yet, so serving refuses after the doctor, before any Temporal connection, worker or poll.
export const telegramReasoningReadinessCode = 'telegram_production_reasoning_unready';

async function serve(host: TelegramProductionDoctorHost, deployment: TelegramProductionDeployment, report: (line: object) => void) {
  report(await doctorTelegramProduction(host, deployment));
  throw new Error(telegramReasoningReadinessCode);
}

// The serving loop, reached once a reasoning readiness channel exists (5b-2 / slice 6).
export async function serveTelegramProductionReady(host: TelegramProductionDoctorHost, deployment: TelegramProductionDeployment,
  report: (line: object) => void) {
  const connection = await NativeConnection.connect({ address: host.config.temporal.address });
  try {
    const workers = await createTelegramProductionWorkers(host, deployment, connection);
    const stop = new AbortController();
    const running = runGoalWorkers(workers).finally(() => stop.abort());
    const onSignal = () => stop.abort();
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);
    try {
      const { once, lane } = telegramProductionLanes(host, deployment);
      await Promise.all([
        pollTelegramProduction(once, host.config.pollIntervalMs, stop.signal, report),
        relayTelegramProduction(lane, host.config.relayIntervalMs, stop.signal, report),
      ]).finally(() => {
        stop.abort();
        for (const worker of workers) if (worker.getState() === 'RUNNING') worker.shutdown();
      });
      await running;
    } finally {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
    }
  } finally { await connection.close(); }
}

const publicCodes = new Set<string>([...telegramProductionDoctorCodes, 'telegram_production_config_required', telegramReasoningReadinessCode,
  'telegram_production_required', 'telegram_production_worker_identity', 'telegram_poll_cursor_conflict', 'goal_worker_failed']);

export async function runTelegramProductionCli(argv: readonly string[], write: (line: string) => void = line => process.stdout.write(line + '\n')) {
  const [command, ...rest] = argv;
  let host: TelegramProductionDoctorHost | undefined;
  try {
    if ((command !== 'doctor' && command !== 'serve') || rest.length) throw new Error('telegram_production_required');
    const deployment = telegramProductionDeployment();
    const release = fileURLToPath(new URL('../..', import.meta.url));
    host = await openTelegramProductionHost(deployment.config, release, deployment.https);
    const report = (line: object) => write(JSON.stringify(line));
    if (command === 'doctor') report(await doctorTelegramProduction(host, deployment));
    else await serve(host, deployment, report);
    return 0;
  } catch (error) {
    // Never emit DSNs, tokens, paths, raw updates or Bot API text.
    const code = error instanceof Error && (publicCodes.has(error.message) || error.message.startsWith('telegram_production_port_required:'))
      ? error.message : 'telegram_production_failed';
    write(JSON.stringify({ status: 'blocked', code }));
    return 1;
  } finally {
    await host?.close();
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = await runTelegramProductionCli(process.argv.slice(2));
}
