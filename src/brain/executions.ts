import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { sameGoal, sameScope, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import { goalKey, workflowKey } from '../persistence/commands.ts';
import type { AuthenticatedIdentity, CredentialVerifier, PrincipalBroker } from '../persistence/policy.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { opaqueWorkflowId } from '../temporal/wire.ts';
import type { BrainExecutionResolver, ExecutionBinding } from './activity.ts';
import { refused } from './authority.ts';

// The participant a reasoning invocation runs as: the builder of a role, or the critic of one critique request.
export type BrainParticipant = Readonly<{ kind: 'builder'; role: string } | { kind: 'critic'; requestDigest: string }>;
// Trusted deployment port: the agent principal assigned to a participant of a Goal. It is not the handoff recipient.
export type BrainAssignments = (path: GoalPath, participant: BrainParticipant, signal: AbortSignal) => Promise<Subject | undefined>;
// Workflow order proof for the execution: true only while the Goal has a running reasoning segment.
export type BrainExecutionOrder = (path: GoalPath, signal: AbortSignal) => Promise<boolean>;

const brand: unique symbol = Symbol('WorkerCredential');
// An in-process credential minted only by this module. Data (config, env, a payload) cannot produce one.
export type WorkerCredential = Readonly<{ [brand]: true; toJSON(): never }>;
const credentials = new WeakSet<WorkerCredential>();
const identities = new WeakMap<WorkerCredential, AuthenticatedIdentity>();

// The verifier the reasoning worker's PrincipalBroker is built with. It accepts only credentials this module minted.
export const verifyWorkerCredential: CredentialVerifier<WorkerCredential> = Object.freeze((credential: WorkerCredential) => {
  const identity = credentials.has(credential) ? identities.get(credential) : undefined;
  return identity ? Promise.resolve({ ...identity }) : Promise.reject(new Error('worker_credential_invalid'));
});

// The external identity of an agent principal on channel `worker`; its digest is the `identity.bind` externalDigest.
export const workerExternalId = (environmentId: string, principalId: string) => `worker:${environmentId}:${principalId}`;
export const workerExternalDigest = (environmentId: string, principalId: string) => sha256(workerExternalId(environmentId, principalId));

function mint(identity: AuthenticatedIdentity): WorkerCredential {
  const credential: WorkerCredential = Object.freeze({
    [brand]: true as const,
    toJSON(): never { throw new Error('worker_credential_not_serializable'); },
  });
  credentials.add(credential);
  identities.set(credential, Object.freeze(identity));
  return credential;
}

const participantOf = (binding: ExecutionBinding): BrainParticipant | undefined => {
  const participant: BrainParticipant = binding.critiqueRequestDigest
    ? { kind: 'critic', requestDigest: binding.critiqueRequestDigest } : { kind: 'builder', role: binding.role };
  const expected = participant.kind === 'critic' ? `critic:${participant.requestDigest}` : `builder:${participant.role}`;
  return expected === binding.participantId ? participant : undefined;
};

// The running reasoning segment of the Goal, read on the reasoning worker's own context.
export function reasoningSegmentOrder(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext): BrainExecutionOrder {
  return Object.freeze(async (path: GoalPath, signal: AbortSignal) => {
    signal.throwIfAborted();
    return broker.run(context, { purpose: 'command', action: 'read' }, async sql => (await sql.query(
      `SELECT 1 FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2) AND status='running'`, [...goalKey(path)])).rows.length === 1,
    signal);
  });
}

// Execution identity for the Brain port (G4 S6a-1). Every call re-resolves the current authenticated execution:
// the Temporal workflow of the Goal, a running reasoning segment, the participant's assigned agent principal and its
// live `worker` identity binding through PrincipalBroker. Nothing comes from Workflow input, history, prompt or Goal
// creator, and nothing is cached. The Temporal run, activity and attempt are recorded in the session ID, not compared.
export function createBrainExecutions(config: {
  principals: Pick<PrincipalBroker<WorkerCredential>, 'resolve' | 'environmentId'>;
  assignments: BrainAssignments; order: BrainExecutionOrder;
}): BrainExecutionResolver {
  const { principals, assignments, order } = config;
  return Object.freeze({
    async resolve(binding: ExecutionBinding, signal: AbortSignal) {
      signal.throwIfAborted();
      const { path, temporal } = binding;
      const participant = participantOf(binding);
      if (!participant || temporal.workflowId !== opaqueWorkflowId(workflowKey(principals.environmentId, path))) return;
      try {
        const subject = await assignments(path, participant, signal);
        signal.throwIfAborted();
        if (!subject || !await order(path, signal)) return;
        signal.throwIfAborted();
        const credential = mint({ channel: 'worker', externalId: workerExternalId(principals.environmentId, subject.principalId),
          sessionId: canonicalDigest(temporal) });
        const context = await principals.resolve(credential, path.scope);
        signal.throwIfAborted();
        if (context.channel !== 'worker' || !sameSubject(context.principal.subject, subject)
            || !sameScope(context.principal.scope, path.scope)) return;
        const execution = { path: { scope: path.scope, goalId: path.goalId }, participantId: binding.participantId };
        return sameGoal(execution.path, path) ? { context, execution } : undefined;
      } catch (error) {
        signal.throwIfAborted();
        if (refused(error)) return;
        throw error;
      }
    },
  });
}
