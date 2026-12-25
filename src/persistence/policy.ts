import { randomUUID } from 'node:crypto';
import { brainInvocationRow } from '../brain/invocation.ts';
import type { BrainInvocation } from '../brain/invocation.ts';
import { z } from 'zod';
import { canonicalDigest, canonicalize } from '../contracts/digests.ts';
import { GrantRefSchema, GrantSchema, ResourceSchema, sameResource } from '../contracts/expansion.ts';
import type { Grant, Resource } from '../contracts/expansion.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import {
  createOperationAuthorizer, decide, IdentityBindingSchema, OPERATION_REGISTRY, OperationSchema,
  PolicyDecisionSchema, policyRequestFields, PolicyRequestSchema, RolePolicySchema, TELEGRAM_RESPOND_OPERATION,
} from '../contracts/policy.ts';
import type {
  AuthorizedOperation, Operation, OperationId, PolicyAuthority, PolicyBinding, PolicyDecision, PolicyRequest, RegistryRow,
} from '../contracts/policy.ts';
import { DomainDenial, deny, id, ProductSchema, ScopeSchema, SubjectSchema } from '../contracts/scope.ts';
import type { Product, Scope } from '../contracts/scope.ts';
import { DenialSchema, genesis, isRegistryDenial, Recovery, registryDenial, RegistryDenialInputSchema } from './journal.ts';
import type { Denial, DenialJournal, RegistryDenial, RegistryDenialInput } from './journal.ts';
import { postgresPool, requireTransaction, rollbackWith, scopeKey, tenantBinding, transaction, withConnection } from './postgres.ts';
import type { ConnectionPool, DeploymentPolicy, JournalHead, Sql } from './postgres.ts';
import { PrincipalBroker, receipt } from './principal-broker.ts';
import type { CredentialVerifier } from './principal-broker.ts';

export { PrincipalBroker };
export type { AuthenticatedIdentity, CredentialVerifier } from './principal-broker.ts';

const operationMap = (registry: readonly RegistryRow[]) =>
  new Map<string, Operation>(registry.map(row => [row.operationId, OperationSchema.parse(row)]));
const accessControl = { purpose: 'access-control', action: 'read' } as const;
const operationName = PolicyRequestSchema.pick({ operation: true }).strip();
type ReceiptBinding = Exclude<PolicyBinding, { kind: 'explain' | 'policy_mutation' }>;
type OperatorSignal = (code: 'policy_receipt_unavailable', decisionId: string) => void;

function reportReceiptFailure(code: 'policy_receipt_unavailable', decisionId: string) {
  process.emitWarning(decisionId, { code });
}

export class PolicyDenied extends Error {
  constructor(readonly decisionId: string, readonly code?: string) {
    super('denied');
  }
}

type BoundPrincipals = Pick<PrincipalBroker<never>,
  'transactions' | 'join' | 'bind' | 'authority' | 'head' | 'recordDenial' | 'environmentId' | 'policyDigest'>
  & Partial<Pick<PrincipalBroker<never>, 'registry'>>;

const decisionBody = PolicyDecisionSchema.omit({ decisionId: true }).strip();

function reviseDecision(decision: PolicyDecision, outcome: PolicyDecision['outcome'], code: string): PolicyDecision {
  const body = decisionBody.parse({ ...decision, outcome, code });
  return { ...body, decisionId: canonicalDigest(body) };
}

function refusal(decision: PolicyDecision, code: string): PolicyDecision {
  return reviseDecision(decision, 'deny', code);
}

type OperationFacts = Pick<PolicyAuthority, 'approval' | 'goalOwner' | 'workflowOrder' | 'handoffWait' | 'telegramCallback'> & {
  approvalGrants?: PolicyAuthority['grants'];
};
type PolicyChecks = {
  // S4 supplies the existing, operation-specific SQL proof on this same transaction.
  load?: (sql: Sql, request: PolicyRequest, snapshot: Pick<PolicyAuthority, 'now' | 'epoch'>) => Promise<OperationFacts>;
  recheck?: (sql: Sql, decision: Readonly<PolicyDecision>) => Promise<boolean>;
  beforeCommandReceipt?: () => Promise<void>;
  // A retry must reauthorize, but an exact committed inbox replay cannot acquire a second linked receipt.
  commandReplay?: { requestHash: string; legacyPilotBind?: boolean };
  commandRequestHash?: string;
  brainRead?: BrainInvocation;
};

// A transaction-local domain proof can report a known refusal without treating I/O or SQL failures as denials.
export class PolicyProofDenied extends Error {}

// The received update a Telegram write's SQL allow rechecks, as the gate's evidence named it.
function telegramUpdateRef(evidence: PolicyAuthority['telegramCallback']) {
  return evidence ? { generation: evidence.generation, updateId: evidence.updateId, reviewId: evidence.reviewId,
    kind: evidence.kind, textDigest: evidence.textDigest } : null;
}

export class PolicyGate {
  // Only decisions this gate rechecked in SQL and recorded in the work transaction can be minted, once each.
  readonly #recorded = new WeakMap<Readonly<PolicyDecision>, Sql>();
  readonly #issuer = createOperationAuthorizer(decision => Promise.resolve(this.#recorded.delete(decision)));
  readonly requireAuthorizedOperation: ReturnType<typeof createOperationAuthorizer>['requireAuthorizedOperation'] =
    this.#issuer.requireAuthorizedOperation;

  readonly #operations: ReadonlyMap<string, Operation>;

  constructor(private readonly principals: BoundPrincipals, private readonly signal: OperatorSignal = reportReceiptFailure) {
    this.#operations = operationMap(principals.registry ?? OPERATION_REGISTRY);
  }

  // The registry row this gate's deployment decides the operation against.
  operation(operationId: string): Operation | undefined {
    return this.#operations.get(operationId);
  }

  async authorize<Op extends OperationId, T>(
    context: TenantContext, request: PolicyRequest & { operation: Op }, binding: ReceiptBinding,
    work: (sql: Sql, token: AuthorizedOperation<Op>, decision: Readonly<PolicyDecision>) => Promise<T>, checks?: PolicyChecks,
  ): Promise<T> {
    const parsed = PolicyRequestSchema.safeParse(request).data;
    const purpose = parsed?.purpose ?? accessControl.purpose;
    const action = this.#operations.get(operationName.safeParse(request).data?.operation ?? '')?.privilege === 'export' ? 'export' : 'read';
    return this.principals.transactions.run(context, { purpose, action }, async sql => {
      const decision = await this.authorizeIn(sql, context, request, binding, checks);
      return this.withAuthorizedIn(sql, request.operation, decision, token => {
        const operation = work(sql, token, decision);
        return sql.failure ? Promise.race([sql.failure, operation]) : operation;
      });
    });
  }

  async authorizeIn(sql: Sql, context: TenantContext, input: unknown, binding: ReceiptBinding,
    checks: PolicyChecks = {}): Promise<Readonly<PolicyDecision>> {
    return this.#evaluateIn(sql, context, input, binding, checks, true);
  }

  // Check authority before a claim or after off-transaction I/O, without recording an allow or issuing a token.
  async checkIn(sql: Sql, context: TenantContext, input: unknown,
    binding: ReceiptBinding | { kind: 'explain' }, checks: PolicyChecks = {}): Promise<void> {
    await this.#evaluateIn(sql, context, input, binding, checks, false);
  }

  async withAuthorizedIn<Op extends OperationId, T>(sql: Sql, operation: Op, decision: Readonly<PolicyDecision>,
    work: (token: AuthorizedOperation<Op>) => Promise<T>): Promise<T> {
    requireTransaction(sql);
    if (this.#recorded.get(decision) !== sql) return deny('operation_not_authorized');
    return this.#issuer.authorizeDecision(operation, decision, Number.MAX_SAFE_INTEGER, work);
  }

  async #evaluateIn(sql: Sql, context: TenantContext, input: unknown, binding: ReceiptBinding | { kind: 'explain' }, checks: PolicyChecks,
    record: boolean): Promise<Readonly<PolicyDecision>> {
    requireTransaction(sql);
    try {
      return await this.#authorizeIn(sql, context, input, binding, checks, record);
    } catch (error) {
      return rollbackWith(sql, error);
    }
  }

  async #authorizeIn(sql: Sql, context: TenantContext, input: unknown, binding: ReceiptBinding | { kind: 'explain' },
    checks: PolicyChecks, record: boolean): Promise<Readonly<PolicyDecision>> {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    const request = PolicyRequestSchema.safeParse(input).data;
    const row = this.#operations.get(operationName.safeParse(input).data?.operation ?? '');
    const bound = tenantBinding(sql);
    let head: JournalHead;
    try {
      head = await this.principals.join(sql, context, request?.purpose ?? accessControl.purpose,
        row?.privilege === 'export' ? 'export' : 'read');
    } catch (error) {
      // The transaction is bound to another purpose, action or context of this deployment: record the refusal under
      // the identity that owns the transaction, after the rollback, and deny like any other refusal.
      if (!(error instanceof Error) || error.message !== 'policy_transaction_binding_mismatch' || !bound
          || bound.deployment?.environmentId !== this.principals.environmentId
          || bound.deployment.policyDigest !== this.principals.policyDigest) throw error;
      const owner = bound.context;
      const decision = refusal(decide(owner, input, undefined, binding), 'policy_transaction_binding_mismatch');
      return rollbackWith(sql, new PolicyDenied(decision.decisionId, decision.code), () => this.principals.recordDenial(owner, bound.head,
        decision, request?.correlationId ?? randomUUID(), this.signal));
    }
    const authority = await this.principals.authority(sql, context, head, row);
    const reject = (decision: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(decision.decisionId, decision.code),
      () => this.principals.recordDenial(context, head, decision, request?.correlationId ?? randomUUID(), this.signal));

    let decision = decide(context, input, authority, binding);
    let telegramCallback: PolicyAuthority['telegramCallback'];
    // A target lookup is permitted only after the context, endpoint, role, purpose and scope checks passed.
    if (row && request && (decision.outcome === 'allow' || ['grant_invalid_or_expired', 'goal_owner_required',
      'current_owner_approval_required', 'workflow_order_required', 'stale_handoff_recipient',
      'telegram_callback_required'].includes(decision.code))) {
      if (row.grantSubject === 'caller' && request.grant) {
        const { grant, resource } = request;
        // SQL derives action and privilege from the operation, so a caller cannot read grants under a weaker privilege.
        const { rows } = await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)', [
          scopeKey(resource.scope), grant.grantId, grant.revision, grant.revokeEpoch,
          resource.kind, resource.resourceId, row.operationId,
        ]);
        authority.grants.grants = rows.map(result => GrantSchema.parse(result.body));
        authority.grants.policyVersion = authority.grants.grants[0]?.policyVersion ?? authority.grants.policyVersion;
        decision = decide(context, input, authority, binding);
      }
      if (checks.load && (decision.outcome === 'allow' || ['goal_owner_required', 'current_owner_approval_required',
        'workflow_order_required', 'stale_handoff_recipient', 'telegram_callback_required'].includes(decision.code))) {
        const { approvalGrants, approval, goalOwner, workflowOrder, handoffWait, telegramCallback: loadedCallback } = await checks.load(sql, request, {
          now: authority.now, epoch: { ...authority.epoch },
        }).catch((error: unknown) => {
          if (error instanceof PolicyProofDenied && id.safeParse(error.message).success) {
            return reject(refusal(decision, error.message));
          }
          throw error;
        });
        if (approvalGrants) {
          if (approvalGrants.now !== authority.now || approvalGrants.denyWatermark !== head.sequence
              || approvalGrants.replayedDenyWatermark !== head.sequence) {
            return reject(refusal(decision, 'grant_authority_unavailable'));
          }
          authority.grants = row.grantSubject === 'caller'
            ? { ...authority.grants, grants: [...authority.grants.grants,
              ...approvalGrants.grants.filter(grant => !authority.grants.grants.some(existing => existing.grantId === grant.grantId))] }
            : approvalGrants;
        }
        telegramCallback = loadedCallback;
        decision = decide(context, input, { ...authority, approval, goalOwner, workflowOrder, handoffWait, telegramCallback }, binding);
      }
    }
    if (decision.outcome !== 'allow') return reject(decision);
    if (!request || !row || !decision.binding || decision.binding.kind === 'policy_mutation'
        || (record && decision.binding.kind === 'explain')) {
      return reject(refusal(decision, 'policy_binding_required'));
    }
    if (request.grant?.grantId.startsWith('g5-preplan-close-')) {
      const allowed = row.operationId === 'goal.control.owner' && decision.binding.kind === 'command'
        && checks.commandRequestHash && (await sql.query(
          'SELECT v2.preplan_close_grant_allows($1,$2,$3,$4,$5,$6) AS allowed',
          [request.grant.grantId, decision.binding.goalId, decision.binding.commandId,
            checks.commandRequestHash, request.correlationId, request.expectedRevision],
        )).rows[0]?.allowed === true;
      if (!allowed) return reject(refusal(decision, 'preplan_close_grant_binding'));
    }
    if (checks.recheck && await checks.recheck(sql, structuredClone(decision)) !== true) {
      return reject(refusal(decision, 'policy_sql_recheck_denied'));
    }
    if (!record) return Object.freeze(decision);

    if (checks.commandReplay) {
      if (decision.binding.kind !== 'command') return reject(refusal(decision, 'policy_binding_required'));
      // Historical recovery cuts can verify the original grant with exact command replay.
      const supportsReissue = checks.commandReplay.legacyPilotBind && (await sql.query(
        "SELECT pg_catalog.to_regprocedure('v2.policy_legacy_create_replay(text,text,text,text,text,text,text)') IS NOT NULL AS available",
      )).rows[0]?.available === true;
      const replayQuery = supportsReissue
        ? 'SELECT v2.policy_legacy_create_replay($1,$2,$3,$4,$5,$6,$7) AS linked'
        : 'SELECT v2.policy_command_replay($1,$2,$3,$4,$5,$6,$7) AS linked';
      const linked = await sql.query(replayQuery, [
        decision.binding.goalId, decision.binding.commandId, checks.commandReplay.requestHash, row.operationId,
        decision.requestDigest, decision.targetDigest, request.correlationId,
      ]);
      if (linked.rows[0]?.linked !== true) return reject(refusal(decision, 'policy_command_receipt_mismatch'));
      return Object.freeze(decision);
    }
    if (decision.binding.kind === 'command') await checks.beforeCommandReceipt?.();

    const grant = decision.grant && { ...decision.grant, scopeId: scopeKey(request.resource.scope) };
    const checkedRequest = row.operationId === 'goal.redrive' || row.operationId === 'replan.record_owner_evidence'
      || (row.operationId === 'usage.append' && decision.binding.kind === 'invocation')
      ? { requestBytes: canonicalize(1, policyRequestFields(request)), targetBytes: canonicalize(1, request.resource) } : undefined;
    try {
      if (checks.brainRead) {
        if (row.operationId !== 'evidence.read' || decision.binding.kind !== 'read' || !grant) {
          return reject(refusal(decision, 'policy_binding_required'));
        }
        await sql.query(`SELECT v2.record_brain_read_allow($1,$2,
          jsonb_populate_record(NULL::v2.brain_read_invocation,$3))`, [
          receipt(decision, request.correlationId), grant, brainInvocationRow(checks.brainRead),
        ]);
      } else if (row.operationId === 'telegram.command.goal-question' && decision.binding.kind === 'command') {
        await sql.query('SELECT v2.record_telegram_feedback_allow($1,$2,$3)', [
          receipt(decision, request.correlationId), decision.binding, grant,
        ]);
      } else if (row.operationId === 'telegram.command.goal-request-changes' && decision.binding.kind === 'command') {
        // #356: a Request changes click terminates at its ForceReply prompt receipt.
        // #356 F-01: SQL rechecks the received update and the action gate's allow the evidence names.
        await sql.query('SELECT v2.record_telegram_prompt_allow($1,$2,$3,$4)', [
          receipt(decision, request.correlationId), decision.binding, grant, telegramUpdateRef(telegramCallback),
        ]);
      } else if (row.operationId === TELEGRAM_RESPOND_OPERATION) {
        await sql.query('SELECT v2.record_telegram_respond_allow($1,$2,$3,$4)', [
          receipt(decision, request.correlationId), decision.binding, grant, telegramUpdateRef(telegramCallback),
        ]);
      } else {
        await sql.query('SELECT v2.record_policy_allow($1,$2,$3,$4,$5)', [
          { ...receipt(decision, request.correlationId), ...checkedRequest }, row.operationId, row.privilege, decision.binding, grant,
        ]);
      }
    } catch (error) {
      if (databaseRefusal(error)) return reject(refusal(decision, 'policy_sql_recheck_denied'));
      if (decision.binding.kind === 'command' && error instanceof Error
          && 'code' in error && error.code === '23505'
          && 'constraint' in error && error.constraint === 'one_policy_allow_per_command') {
        return rollbackWith(sql, new DomainDenial('command_id_conflict'));
      }
      return rollbackWith(sql, new Error('policy_receipt_unavailable'), () => {
        this.signal('policy_receipt_unavailable', decision.decisionId);
        return Promise.resolve();
      });
    }
    const recorded = Object.freeze(decision);
    this.#recorded.set(recorded, sql);
    return recorded;
  }
}

function databaseRefusal(error: unknown): boolean {
  return error instanceof Error && ['policy_allow_not_authorized', 'policy_allow_grant_invalid'].includes(error.message);
}

const IdentityTargetSchema = IdentityBindingSchema.omit({ scopeId: true }).extend({ scope: ScopeSchema });
const RevocationSchema = z.strictObject({ grant: GrantRefSchema, resource: ResourceSchema });
const revocationRow = z.object({
  resource: ResourceSchema, grantor: SubjectSchema, grantor_active: z.boolean(),
});
type AdminOperation = 'grant.delegate' | 'grant.issue_root' | 'identity.bind' | 'grant.revoke';

function adminRequest(operation: AdminOperation, resource: Resource, correlationId: string): PolicyRequest {
  return { version: 1, operation, resource, purpose: accessControl.purpose, correlationId: id.parse(correlationId) };
}

function scopeResource(scope: Scope): Resource {
  if ('productId' in scope) return { scope, kind: 'product', resourceId: scope.productId };
  if ('workspaceId' in scope) return { scope, kind: 'workspace', resourceId: scope.workspaceId };
  if (scope.kind === 'personal_domain') return { scope, kind: 'personal_domain', resourceId: scope.personalDomainId };
  return { scope, kind: 'organization', resourceId: scope.organizationId };
}

function commandBinding(context: TenantContext, request: PolicyRequest, target: unknown) {
  const commandId = canonicalDigest({ scope: request.resource.scope, requester: context.principal.subject,
    operation: request.operation, correlationId: request.correlationId, target });
  return { kind: 'policy_mutation', commandId } as const;
}

const mutationRefusals = new Set([
  'policy_mutation_not_authorized', 'delegation_not_attenuated', 'delegation_depth_exceeded',
  'root_grant_not_authorized', 'identity_binding_not_authorized', 'ambiguous_legacy_grant', 'revoke_not_authorized',
]);

export class PolicyAdmin {
  constructor(private readonly principals: BoundPrincipals, private readonly mutationPool: ConnectionPool,
    private readonly recovery: Recovery, private readonly signal: OperatorSignal = reportReceiptFailure) {}

  async delegate(context: TenantContext, input: Extract<Grant, { kind: 'delegated' }>, correlationId: string) {
    const child = GrantSchema.parse(input);
    if (child.kind !== 'delegated') return deny('delegation_not_attenuated');
    const request = adminRequest('grant.delegate', child.capability.resource, correlationId);
    await this.#mutate(context, request, child, async (sql, head, evidence) => {
      await sql.query('SELECT v2.delegate_grant($1,$2,$3,$4)', [child, head.sequence, head.hash, evidence]);
    });
  }

  async issueRootGrant(context: TenantContext, input: Extract<Grant, { kind: 'direct' }>, correlationId: string) {
    const grant = GrantSchema.parse(input);
    if (grant.kind !== 'direct') return deny('root_grant_not_authorized');
    const request = adminRequest('grant.issue_root', grant.capability.resource, correlationId);
    await this.#mutate(context, request, grant, async (sql, head, evidence) => {
      await sql.query('SELECT v2.issue_root_grant($1,$2,$3,$4)', [grant, head.sequence, head.hash, evidence]);
    });
  }

  async bindIdentity(context: TenantContext, input: z.input<typeof IdentityTargetSchema>, correlationId: string) {
    const parsed = IdentityTargetSchema.safeParse(input);
    if (!parsed.success) return deny('ambiguous_legacy_grant');
    const { scope, ...binding } = parsed.data;
    const request = adminRequest('identity.bind', scopeResource(scope), correlationId);
    await this.#mutate(context, request, parsed.data, async (sql, head, evidence) => {
      await sql.query('SELECT v2.bind_identity($1,$2,$3,$4,$5)', [
        { ...binding, scopeId: scopeKey(scope) }, binding.namedBy, head.sequence, head.hash, evidence,
      ]);
    });
  }

  async #mutate(context: TenantContext, request: PolicyRequest, target: unknown,
    write: (sql: Sql, head: JournalHead, evidence: ReturnType<typeof receipt>) => Promise<void>) {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    const binding = commandBinding(context, request, target);
    await withConnection(this.mutationPool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_runtime_admin');
      // Recovery holds the exclusive form across pending, journal append, replay and reopen.
      // Take the shared lock before reading custody or locking the gate row.
      await sql.query('SELECT pg_advisory_xact_lock_shared(171, 2)');
      const head = await this.principals.head();
      const ready =
        (await sql.query('SELECT v2.policy_mutation_fence($1,$2) AS ready', [head.sequence, head.hash])).rows[0]?.ready === true;
      await this.principals.bind(sql, context, accessControl, head);
      const authority = await this.principals.authority(sql, context, head, operationMap(this.principals.registry ?? OPERATION_REGISTRY).get(request.operation));
      const decision = decide(context, request, authority, binding);
      const reject = (failure: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(failure.decisionId, failure.code),
        () => this.principals.recordDenial(context, head, failure, request.correlationId, this.signal));
      if (!ready) return reject(refusal(decision, 'denial_authority_unavailable'));
      // Delegation attenuates the parent's actual action (e.g. read), checked by the fenced mutator itself.
      if (decision.outcome !== 'allow' && !(request.operation === 'grant.delegate' && decision.code === 'grant_invalid_or_expired')) {
        return reject(decision);
      }
      const allowed = decision.outcome === 'allow' ? decision : reviseDecision(decision, 'allow', 'allow');
      try {
        await write(sql, head, receipt(allowed, request.correlationId));
      } catch (error) {
        if (error instanceof Error && mutationRefusals.has(error.message)) return reject(refusal(decision, error.message));
        throw error;
      }
    }));
  }

  async revoke(context: TenantContext, input: z.input<typeof RevocationSchema>, correlationId: string): Promise<void> {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    const { grant, resource } = RevocationSchema.parse(input);
    const request = adminRequest('grant.revoke', resource, correlationId);
    const commandId = canonicalDigest({ scope: resource.scope, grant, requester: context.principal.subject,
      correlationId: request.correlationId });
    const binding = { kind: 'policy_mutation', commandId } as const;
    const denial: Denial = { commandId: binding.commandId, scope: resource.scope, targetId: grant.grantId, kind: 'revoke_grant' };
    await this.recovery.apply(denial, async (sql, head) => {
      await this.principals.bind(sql, context, accessControl, head);
      const authority = await this.principals.authority(sql, context, head, operationMap(this.principals.registry ?? OPERATION_REGISTRY).get(request.operation));
      const reject = (failure: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(failure.decisionId, failure.code),
        () => this.principals.recordDenial(context, head, failure, request.correlationId, this.signal));
      let decision = decide(context, request, authority, binding);
      if (decision.outcome !== 'allow' && decision.code !== 'revoke_not_authorized') return reject(decision);
      const { rows } = await sql.query('SELECT * FROM v2.policy_revocation_target($1,$2,$3)', [
        grant.grantId, grant.revision, grant.revokeEpoch,
      ]);
      const target = revocationRow.safeParse(rows[0]);
      if (!target.success || !sameResource(resource, target.data.resource)) return reject(refusal(decision, 'revoke_not_authorized'));
      authority.revocation = { grantor: target.data.grantor, grantorActive: target.data.grantor_active };
      decision = decide(context, request, authority, binding);
      if (decision.outcome !== 'allow') return reject(decision);
      const { actorId, principalId } = context.principal.subject;
      try {
        const result = await sql.query('SELECT v2.authorize_revocation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS allowed', [
          scopeKey(denial.scope), grant.grantId, grant.revision, grant.revokeEpoch, actorId, principalId, context.scopeEpoch,
          this.principals.policyDigest, this.principals.environmentId, context.channel, context.sessionId,
          receipt(decision, request.correlationId),
        ]);
        if (result.rows[0]?.allowed !== true) return reject(refusal(decision, 'revoke_not_authorized'));
      } catch (error) {
        if (error instanceof Error && error.message === 'revoke_not_authorized') return reject(refusal(decision, error.message));
        throw error;
      }
    });
  }
}

export type RegistryRecoveryRequest = Omit<RegistryDenialInput, 'requester'>;

/**
 * Registry revocations use the same durable pending -> journal -> projection protocol as grant revocation.
 * F-03: the authorizer runs on the caller's own login under the kind's entry role (EXECUTE is granted to
 * v2_registry_route_writer or v2_registry_credential_writer only). In that one transaction it takes the recovery
 * lock and the gate row, checks CAS and every key the replay will insert (S-01), writes the receipt and opens the
 * pending. Recovery (the recovery login) then appends to custody and replays; it never opens a registry pending.
 */

const authorizerResult = z.object({ state: z.enum(['pending', 'replayed']), denial: z.unknown() });
const registryRefusals = new Set(['brain_registry_scope_unavailable', 'brain_registry_revoke_conflict',
  'brain_credential_revoke_conflict', 'brain_registry_command_conflict', 'brain_registry_recovery_receipt_conflict']);

export class RegistryRecovery {
  constructor(private readonly principals: BoundPrincipals, private readonly recovery: Recovery,
    private readonly routeWriter: ConnectionPool, private readonly credentialWriter: ConnectionPool) {}

  async apply(context: TenantContext, input: RegistryRecoveryRequest): Promise<RegistryDenial> {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    const denial = registryDenial(RegistryDenialInputSchema.parse({
      ...input,
      requester: context.principal.subject,
    }));
    if (denial.callerScopeId !== scopeKey(context.principal.scope)
        || canonicalDigest(denial.scope) !== canonicalDigest(context.principal.scope)) {
      return deny('brain_registry_scope_unavailable');
    }
    const authorize = async (replayOnly = false) => {
      let head: JournalHead | undefined;
      try {
        head = await this.principals.head();
      } catch (error) {
        if (!(error instanceof Error && error.message === 'journal_unwitnessed_tail')) throw error;
        // NULL expected head permits only an already-pending command. The SQL writer still binds identity under the lock.
      }
      const route = denial.kind === 'revoke_brain_route_generation';
      try {
        return await withConnection(route ? this.routeWriter : this.credentialWriter, client => transaction(client, async sql => {
          await sql.query(route ? 'SET LOCAL ROLE v2_registry_route_writer' : 'SET LOCAL ROLE v2_registry_credential_writer');
          await this.principals.bind(sql, context, accessControl, head ?? genesis);
          const { rows } = await sql.query(route ? 'SELECT v2.authorize_brain_route_recovery($1,$2,$3) AS result'
            : 'SELECT v2.authorize_brain_credential_recovery($1,$2,$3) AS result', [denial, head?.sequence ?? null, head?.hash ?? null]);
          const result = authorizerResult.parse(rows[0]?.result);
          const authorized = DenialSchema.parse(result.denial);
          if (!isRegistryDenial(authorized) || authorized.commandId !== denial.commandId
              || authorized.commandDigest !== denial.commandDigest) return deny('brain_registry_revoke_not_authorized');
          if (replayOnly && result.state !== 'replayed') return deny('recovery_required');
          return { state: result.state, denial: authorized };
        }));
      } catch (error) {
        if (error instanceof Error && registryRefusals.has(error.message)) return deny('brain_registry_revoke_not_authorized');
        throw error;
      }
    };
    try {
      const authorized = await authorize();
      if (authorized.state === 'pending') await this.recovery.apply(authorized.denial);
      return authorized.denial;
    } catch (error) {
      // Another exact caller may have advanced the head since the read, or reopened after authorization.
      if (!(error instanceof Error && ['registry_writer_required', 'recovery_required'].includes(error.message))) throw error;
      return (await authorize(true)).denial;
    }
  }

  revokeRoute(context: TenantContext,
    input: Omit<Extract<RegistryDenialInput, { kind: 'revoke_brain_route_generation' }>, 'requester' | 'kind'>) {
    return this.apply(context, { ...input, kind: 'revoke_brain_route_generation' });
  }

  revokeCredential(context: TenantContext,
    input: Omit<Extract<RegistryDenialInput, { kind: 'revoke_brain_principal_credential' }>, 'requester' | 'kind'>) {
    return this.apply(context, { ...input, kind: 'revoke_brain_principal_credential' });
  }
}

// The runtime owns dedicated policy, recovery and registry writer logins. Bootstrap provisioning uses a separate entry point.
export async function createPolicyPersistence<Credential>(options: {
  connections: { app: string; runtimeAdmin: string; recovery: string; routeWriter: string; credentialWriter: string };
  deployment: DeploymentPolicy;
  journal: DenialJournal;
  verify: CredentialVerifier<Credential>;
  telegramProduct?: Product;
  signal?: OperatorSignal;
}) {
  const deployment = { environmentId: id.parse(options.deployment.environmentId), rolePolicy: RolePolicySchema.parse(options.deployment.rolePolicy) };
  const telegramProduct = options.telegramProduct && ProductSchema.parse(options.telegramProduct);
  const pools: ConnectionPool[] = [];
  const open = (connectionString: string, capacity: number) => {
    const pool = postgresPool(connectionString, capacity);
    pools.push(pool);
    return pool;
  };
  try {
    const app = open(options.connections.app, 2);
    const runtimeAdmin = open(options.connections.runtimeAdmin, 1);
    const recoveryPool = open(options.connections.recovery, 1);
    const routeWriter = open(options.connections.routeWriter, 1);
    const credentialWriter = open(options.connections.credentialWriter, 1);
    const principals = new PrincipalBroker(app, options.journal, deployment, options.verify, telegramProduct);
    const recovery = new Recovery(recoveryPool, options.journal);
    return {
      principals, gate: new PolicyGate(principals, options.signal), admin: new PolicyAdmin(principals, runtimeAdmin, recovery, options.signal),
      registry: new RegistryRecovery(principals, recovery, routeWriter, credentialWriter),
      async close() { await Promise.all(pools.map(pool => pool.end())); },
    };
  } catch (error) {
    await Promise.allSettled(pools.map(pool => pool.end()));
    throw error;
  }
}
