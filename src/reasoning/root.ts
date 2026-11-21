import { createBrainTurns } from '../brain/activity.ts';
import type { BrainExecutionResolver, BrainRecord, BrainRoutes, BrainSnapshots, BrainTurns } from '../brain/activity.ts';
import type { CredentialProvider } from '../brain/adapter.ts';
import type { ActivityBrainAuthority } from '../brain/call.ts';
import type { ContextCollector } from '../context/collection.ts';
import type { RunReasoning } from '../temporal/activities.ts';
import { createReasoningActivity } from './activity.ts';

type ReasoningConfig = Parameters<typeof createReasoningActivity>[0];

// The live Brain inputs of the production composition. Each one is a required port; this root never substitutes a
// default, a fallback or the explicit opt-out constant. Owning slices (none merged on develop when this root landed):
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

// The durable BrainRecord sink (PostgresBrainAudit). It must be as available as the reasoning path.
export type BrainAudit = Readonly<{ record: BrainRecord }>;

const required = ['executions', 'policy', 'snapshots', 'credentials', 'routes'] as const;

export function createProductionBrain(ports: BrainPorts, collector: ContextCollector, audit: BrainAudit,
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
  if (typeof audit?.record !== 'function') throw new Error('brain_port_required:audit');
  return createBrainTurns({
    executions: ports.executions, policy: ports.policy, snapshots: ports.snapshots, credentials: ports.credentials,
    routes: ports.routes, collector, record: audit.record,
    ...(options.deadlineMs === undefined ? {} : { deadlineMs: options.deadlineMs }), ...(options.now ? { now: options.now } : {}),
  });
}

// The production composition root of the reasoning Activity. Every turn (builder, critique slot, resume, handoff and
// scheduled turn) passes the live Brain gate; `brain` is set last so no other field can replace it.
export function createProductionReasoning(config: Omit<ReasoningConfig, 'brain'> & {
  brainPorts: BrainPorts; collector: ContextCollector; audit: BrainAudit; brainOptions?: Parameters<typeof createProductionBrain>[3];
}): Promise<RunReasoning> {
  const { brainPorts, collector, audit, brainOptions, ...reasoning } = config;
  const brain = createProductionBrain(brainPorts, collector, audit, brainOptions);
  return createReasoningActivity({ ...reasoning, brain });
}
