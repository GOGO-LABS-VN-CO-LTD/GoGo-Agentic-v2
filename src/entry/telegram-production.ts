import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Client } from '@temporalio/client';
import { Worker } from '@temporalio/worker';
import type { NativeConnection } from '@temporalio/worker';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import type { CommandAuthority } from '../persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { GoalIngress } from '../temporal/ingress.ts';
import { GoalOrder } from '../temporal/store.ts';
import { goalWorkerOptions } from '../temporal/worker.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import { drainTelegramControlNotices, telegramControlNoticeReceiver } from './telegram-control-notices.ts';
import type { TelegramControlNoticeDrain } from './telegram-control-notices.ts';
import { telegramOnce } from './telegram.ts';
import type { TelegramOnceConfig } from './telegram-config.ts';
import type { TelegramProductionDoctorHost } from './telegram-production-doctor.ts';
import { doctorTelegramProduction, openTelegramProductionHost, resolveTelegramControlWorker, telegramProductionDoctorCodes }
  from './telegram-production-doctor.ts';
import { telegramProductionDeployment } from './telegram-production-config.ts';
import type { TelegramProductionDeployment, TelegramProductionHost } from './telegram-production-config.ts';
import { createTelegramProductionLane, telegramProductionDisabled } from './telegram-production-lane.ts';
import type { TelegramProductionLane } from './telegram-production-lane.ts';

const disabled = (code: string) => (): Promise<never> => Promise.reject(new Error(code));

// TGP-P1 (#574): the production composition of one bot's poll lane. Intake (#564) commits Goal, logical Run and
// Topic binding; GoalIngress.wake starts exactly that workflow; the lane serves bound Goal Topics and relays every
// committed Goal that is behind its workflow. Decisions, critique attestation and reservation open in P2+.
type LaneDeployment = { control: Pick<TelegramProductionDeployment['control'], 'goalArtifacts'> };
export function telegramProductionOnceConfig(host: TelegramProductionHost, deployment: LaneDeployment,
  client: Client = host.client): TelegramOnceConfig {
  return telegramProductionLanes(host, deployment, client).once;
}

// The poll configuration, the lane it serves bound Topics with (its relay runs on its own timer), and the workflow notice
// sender the poll path drains after each poll.
export function telegramProductionLanes(host: TelegramProductionHost, deployment: LaneDeployment, client: Client = host.client): {
  once: TelegramOnceConfig; lane: TelegramProductionLane; notices: () => Promise<TelegramControlNoticeDrain> } {
  const { config, route, bot, pool, journal } = host;
  const product = config.scope;
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy, telegramProduct: product };
  const grant = host.grant;
  // TGP-P1b: a Telegram request carries no attachment; the create seals the Owner's request itself as the Goal's
  // direct evidence, with its exact digest, so the planner and critic cite it without any Brain retrieval. I6d 5c-2: the
  // control factory's one live intake (telegram-control-factories.ts): its resolver builds the manifest, and after the
  // create commits its trusted provisioner writes the lineage, the commissioned readers' ACLs, the binding and the
  // `direct` origin in one transaction. The lane no longer substitutes either.
  const intake = deployment.control.goalArtifacts;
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
  // I6d 5c-2: the workflow notices the control worker committed, sent by the poll operator under the bot's poll lease
  // with the Owner's gate read before each claim (telegram-control-notices.ts).
  const operator = new PrincipalBroker(pool, journal, policyDeployment, () => Promise.resolve({ ...host.pollOperator, channel: 'worker' }));
  let noticePoll: TelegramPoll | undefined;
  const notices = async () => {
    noticePoll ??= new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
    return drainTelegramControlNotices(noticePoll, product, host.transport, () => host.gate());
  };
  return { once: { ...once, host: { ...gate, intakeRoute: route, bound: lane } }, lane, notices };
}

// I6d 5c-2: everything the control worker runs with, short of the Temporal worker itself. The worker proof is read from
// custody and resolved just before use, as the commissioned control subject (resolveTelegramControlWorker); the control
// Commands carry the factory's intake and no plan authority (ruling R1); the notice receiver is bound to the context
// resolved here, so the relay ACKs a block notice only after its durable row committed for this worker's Product.
export async function telegramControlRuntime(host: TelegramProductionHost, deployment: TelegramProductionDeployment) {
  const { config, pool, journal } = host;
  const { control } = deployment;
  if (!config.reasoning) throw new Error('telegram_production_isolation');
  if (!config.control) throw new Error('telegram_production_config');
  const ports: [object, string[]][] = [[control, ['readWorkerCredential', 'verifyWorker', 'grant']],
    [control.goalArtifacts.encryption, ['seal']], [control.goalArtifacts, ['resolve', 'provision']]];
  for (const [owner, names] of ports) {
    const missing = names.find(name => typeof (owner as Record<string, unknown>)[name] !== 'function');
    if (missing) throw new Error(`telegram_production_port_required:${missing}`);
  }
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
  const service = new PrincipalBroker(pool, journal, policyDeployment, control.verifyWorker);
  const context = await resolveTelegramControlWorker(service, control, config);
  const commands = new Commands(service.transactions, { gate: new PolicyGate(service), grant: control.grant }, control.goalArtifacts);
  const order = new GoalOrder(service.transactions, context, config.scope, commands);
  return { context, order, notifyWorkflow: telegramControlNoticeReceiver(service.transactions, context, config.scope) };
}

// The long-lived worker of this process: control (workflows + control activities), on the profile's own namespace and
// queues. Planning and authority ports come from the installation module, never from this entry. I6d slice 5: reasoning
// runs as its own process, the standalone reasoning worker entry under `telegram-reasoning-preload.ts`; I6d 5b-1: from
// its own loader of the same commissioned config, which checks its environment, Product and policy against that config.
// This entry composes no reasoning worker, holds no Brain port and requires only the public reasoning commission.
export async function createTelegramProductionWorkers(host: TelegramProductionHost, deployment: TelegramProductionDeployment,
  connection: NativeConnection) {
  const { config } = host;
  const { order, notifyWorkflow } = await telegramControlRuntime(host, deployment);
  const { namespace, controlBuildId, identity } = config.temporal;
  const controlWorker = await Worker.create(goalWorkerOptions({ connection, namespace, environmentId: config.environmentId,
    scope: config.scope, buildId: controlBuildId, order, identity: identity && identity + '-control', notifyWorkflow }));
  return [controlWorker] as const;
}

const pollCodes = new Set(['telegram_poll_busy', 'telegram_gate_closed', 'telegram_reply_unconfirmed', 'telegram_poll_response_unresolved',
  'telegram_poll_rejected', 'telegram_poll_conflict', 'telegram_https_unresolved', 'telegram_delivery_unknown', 'telegram_reply_rejected']);

// One poll at a time on the bot lease; a failed poll keeps its cursor and is retried after the interval. I6d 5c-2: after
// each poll, on the same lease in turn, the committed workflow notices drain (telegramProductionLanes `notices`).
export async function pollTelegramProduction(lanes: Readonly<{ once: TelegramOnceConfig; notices: () => Promise<TelegramControlNoticeDrain> }>,
  intervalMs: number, signal: AbortSignal, report: (line: object) => void) {
  while (!signal.aborted) {
    try {
      const result = await telegramOnce(lanes.once);
      report({ status: result.status, offset: result.offset,
        dispositions: result.dispositions.map(({ updateId, disposition }) => ({ updateId, disposition })) });
      const drained = await lanes.notices();
      if (drained.sent || drained.halted || drained.held) report({ status: 'notified', ...drained });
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
// yet, so serving refuses after the doctor, before any Temporal connection, worker or poll. Review F-07: no other path
// into a serving loop exists until this process can check that readiness.
export const telegramReasoningReadinessCode = 'telegram_production_reasoning_unready';

async function serve(host: TelegramProductionDoctorHost, deployment: TelegramProductionDeployment, report: (line: object) => void) {
  report(await doctorTelegramProduction(host, deployment));
  throw new Error(telegramReasoningReadinessCode);
}

const publicCodes = new Set<string>([...telegramProductionDoctorCodes, 'telegram_production_config_required', telegramReasoningReadinessCode,
  'telegram_production_required', 'telegram_production_worker_identity', 'telegram_poll_cursor_conflict', 'goal_worker_failed']);

export async function runTelegramProductionCli(argv: readonly string[], write: (line: string) => void = line => process.stdout.write(line + '\n')) {
  const [command, ...rest] = argv;
  let host: TelegramProductionDoctorHost | undefined;
  let deployment: TelegramProductionDeployment | undefined;
  try {
    if ((command !== 'doctor' && command !== 'serve') || rest.length) throw new Error('telegram_production_required');
    deployment = telegramProductionDeployment();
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
    await deployment?.control.close().catch(() => undefined);
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = await runTelegramProductionCli(process.argv.slice(2));
}
