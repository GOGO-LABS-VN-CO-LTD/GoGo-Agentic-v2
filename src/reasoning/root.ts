import { createBrainTurns } from '../brain/activity.ts';
import type { BrainExecutionResolver, BrainRoutes, BrainSnapshots, BrainTurns } from '../brain/activity.ts';
import type { CredentialProvider } from '../brain/adapter.ts';
import type { ActivityBrainAuthority } from '../brain/call.ts';
import { goalArtifactCollector } from '../context/artifacts.ts';
import type { GoalArtifactAccess } from '../context/artifacts.ts';
import type { ContextCollector } from '../context/collection.ts';
import { PostgresBrainAudit } from '../persistence/brain-audit.ts';
import type { RunReasoning } from '../temporal/activities.ts';
import { createReasoningActivity } from './activity.ts';
import { ReasoningStore } from './store.ts';
import { loadRouteRegistry, type RouteRegistry } from './routes.ts';

type ReasoningConfig = Parameters<typeof createReasoningActivity>[0];
type StoreArgs = ConstructorParameters<typeof ReasoningStore>;

// The live Brain inputs of the production composition. Each one is a required port; this root never substitutes a
// default, a fallback or the explicit opt-out constant. Owning slices (G4 #74 merged PolicyGate and PrincipalBroker;
// none of these ports is wired yet):
// - executions: the current authenticated Activity resolved through PrincipalBroker on channel `worker` (G4 S6a-1).
// - policy: `evidence.read` on the Brain through PolicyGate, a receipt per mint, deny before provider I/O (G4 S6a-1).
// - snapshots: the frozen per-turn Brain partitions; an empty answer for a Brain-derived turn is an error (G4 S6a-2).
// - credentials, routes: the per-principal provider credential and the one opaque dataset per binding (G8, #32/#34).
export type BrainPorts = Readonly<{
  executions: BrainExecutionResolver;
  policy: ActivityBrainAuthority['authorize'];
  snapshots: BrainSnapshots;
  credentials: CredentialProvider;
  routes: BrainRoutes;
}>;

const required = ['executions', 'policy', 'snapshots', 'credentials', 'routes'] as const;

// `audit` is the durable sink itself, never a callback: a sink that resolves without a committed row would let the
// turn use an unrecorded outcome.
export function createProductionBrain(ports: BrainPorts, collector: ContextCollector, audit: PostgresBrainAudit,
  options: Readonly<{ deadlineMs?: number; now?: () => number }> = {}): BrainTurns {
  for (const name of required) {
    const port: unknown = ports?.[name];
    const usable = name === 'executions' ? typeof (port as BrainExecutionResolver | undefined)?.resolve === 'function'
      : name === 'snapshots' ? typeof (port as BrainSnapshots | undefined)?.resolve === 'function'
        && typeof (port as BrainSnapshots | undefined)?.derived === 'function'
        : typeof port === 'function';
    if (!usable) throw new Error(`brain_port_required:${name}`);
  }
  if (!collector) throw new Error('brain_port_required:collector');
  // The exact class, frozen at construction: a subclass or a replaced `record` is not the durable sink.
  if (!audit || Object.getPrototypeOf(audit) !== PostgresBrainAudit.prototype || !Object.isFrozen(audit)) {
    throw new Error('brain_port_required:audit');
  }
  return createBrainTurns({
    executions: ports.executions, policy: ports.policy, snapshots: ports.snapshots, credentials: ports.credentials,
    routes: ports.routes, collector, record: audit.record,
    ...(options.deadlineMs === undefined ? {} : { deadlineMs: options.deadlineMs }), ...(options.now ? { now: options.now } : {}),
  });
}

type ProductionReasoningConfig = Omit<ReasoningConfig, 'brain' | 'store'> & {
  brainPorts: BrainPorts; brainOptions?: Parameters<typeof createProductionBrain>[3];
  context: StoreArgs[1]; encryption: StoreArgs[3]; keyId: StoreArgs[4]; commands: StoreArgs[5]; artifactAccess: GoalArtifactAccess;
  auditTimeoutMs?: number; routes?: RouteRegistry;
};

// The production composition root of the reasoning Activity. Every turn (builder, critique slot, resume, handoff and
// scheduled turn) passes the live Brain gate. The root builds the store and Brain with one protected collector,
// and builds the durable audit from the reasoning worker's broker and context.
export function createProductionReasoning(config: ProductionReasoningConfig): Promise<RunReasoning> {
  return createProductionReasoningRuntime(config).run;
}

// TGP-P1b I6d slice 5: the same root, also answering its one Brain gate, so the worker's claimed planning step (synthesis
// and every critic slot) resolves and durably audits each turn through exactly the gate, audit sink and collector the
// reasoning Activity uses. There is no second gate.
export function createProductionReasoningRuntime(config: ProductionReasoningConfig): Readonly<{ run: Promise<RunReasoning>; brain: BrainTurns }> {
  if ('store' in config || 'collector' in config) throw new Error('reasoning_external_store');
  const { brainPorts, brainOptions, auditTimeoutMs, context, encryption, keyId, commands, artifactAccess, routes = loadRouteRegistry(), ...reasoning } = config;
  const collector = goalArtifactCollector(reasoning.broker, encryption.open.bind(encryption), artifactAccess);
  const store = new ReasoningStore(reasoning.broker, context, collector, encryption, keyId, commands, routes);
  const audit = new PostgresBrainAudit(reasoning.broker, context, auditTimeoutMs);
  const brain = createProductionBrain(brainPorts, collector, audit, brainOptions);
  const run = createReasoningActivity({ ...reasoning, store, brain });
  return Object.freeze({ run, brain });
}

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q2b): the production Telegram claimed-only profile's Brain gate, composed exactly as
// createProductionReasoning composes the ordinary activity's (the protected Goal artifact collector, the durable audit from
// the worker's broker and context, the live Brain ports), with no ordinary activity, store, slots or launcher. The
// ordinary root keeps its own inline composition, which the S10 composition guard pins.
export function productionBrainComposition(config: Readonly<{ broker: ProductionReasoningConfig['broker']; context: StoreArgs[1];
  open: Parameters<typeof goalArtifactCollector>[1]; artifactAccess: GoalArtifactAccess; brainPorts: BrainPorts;
  brainOptions?: Parameters<typeof createProductionBrain>[3]; auditTimeoutMs?: number }>) {
  const collector = goalArtifactCollector(config.broker, config.open, config.artifactAccess);
  const audit = new PostgresBrainAudit(config.broker, config.context, config.auditTimeoutMs);
  const brain = createProductionBrain(config.brainPorts, collector, audit, config.brainOptions);
  return Object.freeze({ collector, brain });
}
