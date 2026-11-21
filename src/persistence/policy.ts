import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { GrantRefSchema, GrantSchema, ResourceSchema, sameResource } from '../contracts/expansion.ts';
import type { Grant, Resource } from '../contracts/expansion.ts';
import { createTrustedAdapter, requireContext, TelegramAddressSchema, VerifiedSessionSchema } from '../contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../contracts/identity.ts';
import {
  createOperationAuthorizer, decide, IdentityBindingSchema, OPERATION_REGISTRY, OperationSchema,
  PolicyAuthoritySchema, PolicyDecisionSchema, PolicyRequestSchema, rolePolicyDigest, RolePolicySchema,
} from '../contracts/policy.ts';
import type {
  AuthorizedOperation, Operation, OperationId, PolicyAuthority, PolicyBinding, PolicyDecision, PolicyRequest,
} from '../contracts/policy.ts';
import { deny, digest, id, PrincipalSchema, ProductSchema, revision, ScopeSchema, SubjectSchema } from '../contracts/scope.ts';
import type { Product, Scope } from '../contracts/scope.ts';
import { Recovery } from './journal.ts';
import type { Denial, DenialJournal } from './journal.ts';
import {
  bindTenantSettings, ConnectionBroker, JournalHeadSchema, postgresPool, requireTransaction, rollbackWith,
  scopeKey, tenantBinding, transaction, transactionIO, withConnection,
} from './postgres.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy, JournalHead, Sql } from './postgres.ts';

const AuthenticatedIdentitySchema = z.strictObject({
  channel: VerifiedSessionSchema.shape.channel,
  externalId: z.string().min(1).max(512),
  sessionId: id,
  telegram: TelegramAddressSchema.optional(),
});
export type AuthenticatedIdentity = z.infer<typeof AuthenticatedIdentitySchema>;
export type CredentialVerifier<Credential> = (credential: Credential) => Promise<AuthenticatedIdentity>;

const membershipRow = z.object({
  role: PrincipalSchema.shape.role, active: z.boolean(), epoch: z.coerce.number().pipe(revision),
  purposes: PolicyAuthoritySchema.shape.membership.shape.purposes,
  privileges: PolicyAuthoritySchema.shape.membership.shape.privileges,
  environment_id: id.nullable(), policy_digest: digest.nullable(), now: z.date(),
});
const identityRow = z.object({
  scope_id: z.string(), actor_id: id, principal_id: id, role: PrincipalSchema.shape.role,
  epoch: z.coerce.number().pipe(revision),
});
const operations = new Map<string, Operation>(OPERATION_REGISTRY.map(row => [row.operationId, OperationSchema.parse(row)]));
const accessControl = { purpose: 'access-control', action: 'read' } as const;
const operationName = PolicyRequestSchema.pick({ operation: true }).strip();
type ReceiptBinding = Exclude<PolicyBinding, { kind: 'explain' | 'policy_mutation' }>;
type OperatorSignal = (code: 'policy_receipt_unavailable', decisionId: string) => void;

function reportReceiptFailure(code: 'policy_receipt_unavailable', decisionId: string) {
  process.emitWarning(decisionId, { code });
}

// The deployment (environment + role-policy digest) whose broker authenticated a context. A context resolved by one
// broker is refused by a broker of another deployment in the same process.
const resolvedDeployment = new WeakMap<TenantContext, string>();

export class PolicyDenied extends Error {
  constructor(readonly decisionId: string) {
    super('denied');
  }
}

export class PrincipalBroker<Credential> {
  readonly #mint: (session: VerifiedSession) => TenantContext;
  readonly #deployment;
  readonly #rolePolicy;
  readonly transactions: ConnectionBroker;

  constructor(private readonly pool: ConnectionPool, private readonly journal: DenialAuthority, deployment: DeploymentPolicy,
    private readonly verify: CredentialVerifier<Credential>, telegramProduct?: Product) {
    this.#rolePolicy = RolePolicySchema.parse(deployment.rolePolicy);
    this.#deployment = { environmentId: id.parse(deployment.environmentId), policyDigest: rolePolicyDigest(this.#rolePolicy) };
    this.#mint = createTrustedAdapter(session => session, telegramProduct);
    this.transactions = new ConnectionBroker(pool, journal, true, {
      environmentId: this.#deployment.environmentId, rolePolicy: this.#rolePolicy,
    });
  }

  get environmentId() { return this.#deployment.environmentId; }
  get #deploymentKey() { return this.#deployment.environmentId + '|' + this.#deployment.policyDigest; }

  #requireDeployment(context: TenantContext) {
    const origin = resolvedDeployment.get(context);
    if (origin !== undefined && origin !== this.#deploymentKey) deny('invalid_principal_binding');
  }
  get policyDigest() { return this.#deployment.policyDigest; }

  async head(): Promise<JournalHead> {
    return JournalHeadSchema.parse(await transactionIO(() => this.journal.head()));
  }

  async #lock(sql: Sql, head: JournalHead) {
    const locked = await sql.query('SELECT v2.lock_open_gate($1,$2) AS ready', [String(head.sequence), head.hash]);
    if (locked.rows[0]?.ready !== true) deny('denial_authority_unavailable');
  }

  async resolve(credential: Credential, requestedScope: Scope): Promise<TenantContext> {
    const scope = ScopeSchema.parse(requestedScope);
    const identity = AuthenticatedIdentitySchema.parse(await this.verify(credential));
    if (identity.channel === 'gogo_telegram' && (!identity.telegram || identity.telegram.userId !== identity.externalId)) {
      return deny('invalid_principal_binding');
    }
    return withConnection(this.pool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_app');
      const head = await this.head();
      await this.#lock(sql, head);
      const { rows } = await sql.query('SELECT * FROM v2.resolve_principal($1,$2,$3)', [
        identity.channel, sha256(identity.externalId), scopeKey(scope),
      ]);
      const member = identityRow.safeParse(rows[0]);
      if (rows.length !== 1 || !member.success || member.data.scope_id !== scopeKey(scope)) return deny('invalid_principal_binding');
      const { actor_id: actorId, principal_id: principalId, role, epoch } = member.data;
      const context = this.#mint({
        version: 1, authenticatedActorId: actorId, boundScope: scope, channel: identity.channel,
        sessionId: identity.sessionId, scopeEpoch: epoch, ...(identity.telegram && { telegram: identity.telegram }),
        selectedPrincipal: { version: 1, scope, role, subject: { actorId, principalId } },
      });
      // The database fences the deployment on every later use (`v2.binding()`); this binds the context to it in process.
      resolvedDeployment.set(context, this.#deploymentKey);
      return context;
    }));
  }

  async bind(sql: Sql, context: TenantContext, request: Parameters<typeof bindTenantSettings>[2], head: JournalHead) {
    this.#requireDeployment(context);
    await bindTenantSettings(sql, context, request, head, this.#deployment);
  }

  async join(sql: Sql, context: TenantContext, purpose: string, action: 'read' | 'export'): Promise<JournalHead> {
    requireTransaction(sql);
    this.#requireDeployment(context);
    const bound = tenantBinding(sql);
    if (bound) {
      if (bound.context !== context || bound.request.purpose !== purpose || bound.request.action !== action
          || bound.deployment?.environmentId !== this.environmentId || bound.deployment.policyDigest !== this.policyDigest) {
        return deny('policy_transaction_binding_mismatch');
      }
      await this.#lock(sql, bound.head);
      return bound.head;
    }
    const head = await this.head();
    await this.#lock(sql, head);
    await this.bind(sql, context, { purpose, action }, head);
    return head;
  }

  async authority(sql: Sql, context: TenantContext, head: JournalHead, registryRow?: Operation): Promise<PolicyAuthority> {
    // node-postgres decodes text[] but returns arrays of the v2.id domain as strings.
    const { rows } = await sql.query(`SELECT role, active, epoch, purposes::text[] AS purposes,
      privileges, environment_id, policy_digest, now FROM v2.policy_facts()`);
    const member = rows[0] && membershipRow.parse(rows[0]);
    const now = member?.now.toISOString() ?? '1970-01-01T00:00:00.000Z';
    return {
      version: 1, now, channel: context.channel, environmentId: this.environmentId,
      epoch: {
        version: 1, scopeEpoch: member?.epoch ?? context.scopeEpoch, denyWatermark: head.sequence, denyHead: head.hash,
        environmentId: member?.environment_id ?? 'deployment-unavailable',
        rolePolicyDigest: member?.policy_digest ?? '0'.repeat(64),
      },
      membership: {
        principal: { ...context.principal, role: member?.role ?? context.principal.role },
        active: member?.active ?? false, scopeEpoch: member?.epoch ?? context.scopeEpoch,
        purposes: member?.purposes ?? [], privileges: member?.privileges ?? [],
      },
      // Pass a copy to transaction-local consumers so they cannot mutate the broker's release configuration.
      rolePolicy: RolePolicySchema.parse(this.#rolePolicy), ...(registryRow && { registryRow }),
      grants: {
        version: 1, now, policyVersion: this.#rolePolicy.policyId, denyWatermark: head.sequence,
        replayedDenyWatermark: head.sequence, grants: [], revokedGrantIds: [],
      },
    };
  }

  async recordDenial(context: TenantContext, head: JournalHead, decision: PolicyDecision, correlationId: string,
    signal: OperatorSignal) {
    try {
      await withConnection(this.pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_app');
        await this.bind(sql, context, accessControl, head);
        await sql.query('SELECT v2.record_policy_denial($1,$2,$3,$4)', [
          receipt(decision, correlationId), decision.operation, decision.code, decision.grant,
        ]);
      }));
    } catch {
      signal('policy_receipt_unavailable', decision.decisionId);
    }
  }
}

type BoundPrincipals = Pick<PrincipalBroker<never>,
  'transactions' | 'join' | 'bind' | 'authority' | 'head' | 'recordDenial' | 'environmentId' | 'policyDigest'>;

function receipt(decision: PolicyDecision, correlationId: string) {
  return {
    decisionId: decision.decisionId, requestDigest: decision.requestDigest, targetDigest: decision.targetDigest, correlationId,
    ...(decision.binding?.kind === 'policy_mutation' && { commandId: decision.binding.commandId }),
  };
}

const decisionBody = PolicyDecisionSchema.omit({ decisionId: true }).strip();

function reviseDecision(decision: PolicyDecision, outcome: PolicyDecision['outcome'], code: string): PolicyDecision {
  const body = decisionBody.parse({ ...decision, outcome, code });
  return { ...body, decisionId: canonicalDigest(body) };
}

function refusal(decision: PolicyDecision, code: string): PolicyDecision {
  return reviseDecision(decision, 'deny', code);
}

type OperationFacts = Pick<PolicyAuthority, 'approval' | 'goalOwner' | 'workflowOrder' | 'handoffWait'> & {
  approvalGrants?: PolicyAuthority['grants'];
};
type PolicyChecks = {
  // S4 supplies the existing, operation-specific SQL proof on this same transaction.
  load?: (sql: Sql, request: PolicyRequest, snapshot: Pick<PolicyAuthority, 'now' | 'epoch'>) => Promise<OperationFacts>;
  recheck?: (sql: Sql, decision: Readonly<PolicyDecision>) => Promise<boolean>;
  // A retry must reauthorize, but an exact committed inbox replay cannot acquire a second linked receipt.
  commandReplay?: boolean;
};

export class PolicyGate {
  // Only decisions this gate rechecked in SQL and recorded in the work transaction can be minted, once each.
  readonly #recorded = new WeakSet<Readonly<PolicyDecision>>();
  readonly #issuer = createOperationAuthorizer(decision => Promise.resolve(this.#recorded.delete(decision)));
  readonly requireAuthorizedOperation: ReturnType<typeof createOperationAuthorizer>['requireAuthorizedOperation'] =
    this.#issuer.requireAuthorizedOperation;

  constructor(private readonly principals: BoundPrincipals, private readonly signal: OperatorSignal = reportReceiptFailure) {}

  async authorize<Op extends OperationId, T>(
    context: TenantContext, request: PolicyRequest & { operation: Op }, binding: ReceiptBinding,
    work: (sql: Sql, token: AuthorizedOperation<Op>, decision: Readonly<PolicyDecision>) => Promise<T>, checks?: PolicyChecks,
  ): Promise<T> {
    const parsed = PolicyRequestSchema.safeParse(request).data;
    const purpose = parsed?.purpose ?? accessControl.purpose;
    const action = operations.get(parsed?.operation ?? '')?.privilege === 'export' ? 'export' : 'read';
    return this.principals.transactions.run(context, { purpose, action }, async sql => {
      const decision = await this.authorizeIn(sql, context, request, binding, checks);
      return this.#issuer.authorizeDecision(request.operation, decision, Number.MAX_SAFE_INTEGER, token => {
        const operation = work(sql, token, decision);
        return sql.failure ? Promise.race([sql.failure, operation]) : operation;
      });
    });
  }

  async authorizeIn(sql: Sql, context: TenantContext, input: unknown, binding: ReceiptBinding,
    checks: PolicyChecks = {}): Promise<Readonly<PolicyDecision>> {
    requireTransaction(sql);
    try {
      return await this.#authorizeIn(sql, context, input, binding, checks);
    } catch (error) {
      return rollbackWith(sql, error);
    }
  }

  async #authorizeIn(sql: Sql, context: TenantContext, input: unknown, binding: ReceiptBinding,
    checks: PolicyChecks): Promise<Readonly<PolicyDecision>> {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    const request = PolicyRequestSchema.safeParse(input).data;
    const row = operations.get(operationName.safeParse(input).data?.operation ?? '');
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
      return rollbackWith(sql, new PolicyDenied(decision.decisionId), () => this.principals.recordDenial(owner, bound.head,
        decision, request?.correlationId ?? randomUUID(), this.signal));
    }
    const authority = await this.principals.authority(sql, context, head, row);
    const reject = (decision: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(decision.decisionId),
      () => this.principals.recordDenial(context, head, decision, request?.correlationId ?? randomUUID(), this.signal));

    let decision = decide(context, input, authority, binding);
    // A target lookup is permitted only after the context, endpoint, role, purpose and scope checks passed.
    if (row && request && (decision.outcome === 'allow' || ['grant_invalid_or_expired', 'goal_owner_required',
      'current_owner_approval_required', 'workflow_order_required', 'stale_handoff_recipient'].includes(decision.code))) {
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
        'workflow_order_required', 'stale_handoff_recipient'].includes(decision.code))) {
        const { approvalGrants, approval, goalOwner, workflowOrder, handoffWait } = await checks.load(sql, request, {
          now: authority.now, epoch: { ...authority.epoch },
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
        decision = decide(context, input, { ...authority, approval, goalOwner, workflowOrder, handoffWait }, binding);
      }
    }
    if (decision.outcome !== 'allow') return reject(decision);
    if (!request || !row || !decision.binding || ['explain', 'policy_mutation'].includes(decision.binding.kind)) {
      return reject(refusal(decision, 'policy_binding_required'));
    }
    if (checks.recheck && await checks.recheck(sql, structuredClone(decision)) !== true) {
      return reject(refusal(decision, 'policy_sql_recheck_denied'));
    }

    const grant = decision.grant && { ...decision.grant, scopeId: scopeKey(request.resource.scope) };
    const replay = checks.commandReplay === true && decision.binding.kind === 'command';
    try {
      if (replay) await sql.query('SAVEPOINT policy_command_replay');
      await sql.query('SELECT v2.record_policy_allow($1,$2,$3,$4,$5)', [
        receipt(decision, request.correlationId), row.operationId, row.privilege, decision.binding, grant,
      ]);
    } catch (error) {
      if (replay && error instanceof Error && error.message === 'duplicate_policy_allow'
          && (error as { code?: string }).code === '23505') {
        await sql.query('ROLLBACK TO SAVEPOINT policy_command_replay');
        await sql.query('RELEASE SAVEPOINT policy_command_replay');
        return Object.freeze(decision);
      }
      if (databaseRefusal(error)) return reject(refusal(decision, 'policy_sql_recheck_denied'));
      return rollbackWith(sql, new Error('policy_receipt_unavailable'), () => {
        this.signal('policy_receipt_unavailable', decision.decisionId);
        return Promise.resolve();
      });
    }
    if (replay) await sql.query('RELEASE SAVEPOINT policy_command_replay');
    const recorded = Object.freeze(decision);
    this.#recorded.add(recorded);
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
    const initialHead = await this.principals.head();
    const binding = commandBinding(context, request, target);
    await withConnection(this.mutationPool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_runtime_admin');
      const lock = async (head: JournalHead) =>
        (await sql.query('SELECT v2.policy_mutation_fence($1,$2) AS ready', [head.sequence, head.hash])).rows[0]?.ready === true;
      let head = initialHead;
      let ready = await lock(head);
      if (!ready) {
        // A completed revocation may have advanced the journal while this writer waited for the fence.
        head = await this.principals.head();
        ready = await lock(head);
      }
      await this.principals.bind(sql, context, accessControl, head);
      const authority = await this.principals.authority(sql, context, head, operations.get(request.operation));
      const decision = decide(context, request, authority, binding);
      const reject = (failure: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(failure.decisionId),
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
      const authority = await this.principals.authority(sql, context, head, operations.get(request.operation));
      const reject = (failure: PolicyDecision): never => rollbackWith(sql, new PolicyDenied(failure.decisionId),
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

// The runtime owns three dedicated logins. Bootstrap provisioning uses a separate entry point.
export async function createPolicyPersistence<Credential>(options: {
  connections: { app: string; runtimeAdmin: string; recovery: string };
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
    const principals = new PrincipalBroker(app, options.journal, deployment, options.verify, telegramProduct);
    const recovery = new Recovery(recoveryPool, options.journal);
    return {
      principals, gate: new PolicyGate(principals, options.signal), admin: new PolicyAdmin(principals, runtimeAdmin, recovery, options.signal),
      async close() { await Promise.all(pools.map(pool => pool.end())); },
    };
  } catch (error) {
    await Promise.allSettled(pools.map(pool => pool.end()));
    throw error;
  }
}
