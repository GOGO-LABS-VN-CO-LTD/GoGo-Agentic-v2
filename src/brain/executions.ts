import { scopeKey } from '../persistence/postgres.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { AGENT_ROLES } from '../contracts/policy.ts';
import { deny, sameGoal, sameScope, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, Scope, Subject } from '../contracts/scope.ts';
import { goalKey, workflowKey } from '../persistence/commands.ts';
import type { AuthenticatedIdentity, CredentialVerifier, PrincipalBroker } from '../persistence/policy.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { opaqueWorkflowId } from '../temporal/wire.ts';
import type { BrainExecutionResolver, ExecutionBinding } from './activity.ts';
import { refused } from './authority.ts';
import type { BrainCallRequest } from './call.ts';

// The participant a reasoning invocation runs as: the builder of a role, or the critic of one critique request.
export type BrainParticipant = Readonly<{ kind: 'builder'; role: string } | { kind: 'critic'; requestDigest: string }>;
// A plan-author lookup identifies the original builder of the plan reviewed by this request in this Goal.
// The deployment supplies that binding from trusted assignments, including when role assignments later change.
export type BrainAssignmentLookup = BrainParticipant | Readonly<{ kind: 'plan-author'; requestDigest: string }>;
export type BrainAssignments = (path: GoalPath, lookup: BrainAssignmentLookup, signal: AbortSignal) => Promise<Subject | undefined>;
// Workflow order proof for the execution: true only while the Goal has a running reasoning segment.
export type BrainExecutionOrder = (path: GoalPath, signal: AbortSignal) => Promise<boolean>;

const brand: unique symbol = Symbol('WorkerCredential');
// An in-process credential minted only by this module. Data (config, env, a payload) cannot produce one.
export type WorkerCredential = Readonly<{ [brand]: true; toJSON(): never }>;
export type WorkerCredentialIssuer = Readonly<{ verify: CredentialVerifier<WorkerCredential> }>;
const minters = new WeakMap<WorkerCredentialIssuer, (identity: AuthenticatedIdentity) => WorkerCredential>();
const agentRoles = new Set<TenantContext['principal']['role']>(AGENT_ROLES);

// One issuer/verifier pair per reasoning worker. A real credential from one worker is invalid in every other worker.
export function createWorkerCredentialIssuer(): WorkerCredentialIssuer {
  const identities = new WeakMap<WorkerCredential, AuthenticatedIdentity>();
  const issuer: WorkerCredentialIssuer = Object.freeze({
    verify: Object.freeze((credential: WorkerCredential) => {
      const identity = identities.get(credential);
      return identity ? Promise.resolve({ ...identity }) : Promise.reject(new Error('worker_credential_invalid'));
    }),
  });
  minters.set(issuer, identity => {
    const credential: WorkerCredential = Object.freeze({
      [brand]: true as const,
      toJSON(): never { throw new Error('worker_credential_not_serializable'); },
    });
    identities.set(credential, Object.freeze(identity));
    return credential;
  });
  return issuer;
}

// The external identity of an agent principal on channel `worker`; its digest is the `identity.bind` externalDigest.
export const workerExternalId = (environmentId: string, principalId: string) => `worker:${environmentId}:${principalId}`;
export const workerExternalDigest = (environmentId: string, principalId: string) => sha256(workerExternalId(environmentId, principalId));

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
  principals: Pick<PrincipalBroker<WorkerCredential>, 'resolve' | 'environmentId' | 'recordBrainReadDenial'>;
  workerContext: (scope: Scope) => TenantContext | undefined;
  credentials: WorkerCredentialIssuer; assignments: BrainAssignments; order: BrainExecutionOrder;
}): BrainExecutionResolver {
  const { principals, workerContext, assignments, order } = config;
  const mint = minters.get(config.credentials);
  if (!mint) throw new Error('worker_credential_issuer_invalid');
  return Object.freeze({
    async resolve(binding: ExecutionBinding, signal: AbortSignal, mintRequest?: BrainCallRequest) {
      signal.throwIfAborted();
      const { path, temporal } = binding;
      let subject: Subject | undefined;
      try {
        const participant = participantOf(binding);
        if (!participant || temporal.workflowId !== opaqueWorkflowId(workflowKey(principals.environmentId, path))) {
          return deny('invalid_principal_binding');
        }
        subject = await assignments(path, participant, signal);
        signal.throwIfAborted();
        if (!subject || !await order(path, signal)) return deny('invalid_principal_binding');
        signal.throwIfAborted();
        if (participant.kind === 'critic') {
          const builder = await assignments(path, { kind: 'plan-author', requestDigest: participant.requestDigest }, signal);
          signal.throwIfAborted();
          if (!builder || builder.principalId === subject.principalId) return deny('invalid_principal_binding');
        }
        const credential = mint({ channel: 'worker', externalId: workerExternalId(principals.environmentId, subject.principalId),
          sessionId: canonicalDigest(temporal) });
        const context = await principals.resolve(credential, path.scope);
        signal.throwIfAborted();
        if (context.channel !== 'worker' || !agentRoles.has(context.principal.role) || !sameSubject(context.principal.subject, subject)
            || !sameScope(context.principal.scope, path.scope)) return deny('invalid_principal_binding');
        const execution = { path: { scope: path.scope, goalId: path.goalId }, participantId: binding.participantId };
        if (!sameGoal(execution.path, path)) return deny('invalid_principal_binding');
        return { context, execution, proof: Object.freeze({
          ...temporal, environmentId: principals.environmentId, callerScopeId: scopeKey(path.scope),
          goalId: path.goalId, participantId: binding.participantId, deliveryAttemptId: binding.deliveryAttemptId,
        }), recordScopeDenial: (request: BrainCallRequest, signal: AbortSignal) =>
          principals.recordBrainReadDenial(context, path.scope, request, 'cross_scope_resource', signal) };
      } catch (error) {
        signal.throwIfAborted();
        if (!refused(error)) throw error;
        if (mintRequest) {
          // Attribute an execution refusal to the trusted worker for this Goal's scope.
          // A failed receipt write must propagate and must never be retried here.
          const context = workerContext(path.scope);
          if (!context) throw new Error('policy_receipt_unavailable');
          await principals.recordBrainReadDenial(context, path.scope, mintRequest, 'invalid_principal_binding', signal, subject);
        }
        return undefined;
      }
    },
  });
}
