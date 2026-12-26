import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { createTrustedAdapter, requireContext, TelegramAddressSchema, VerifiedSessionSchema } from '../contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../contracts/identity.ts';
import { deny, digest, DomainDenial, id, PrincipalSchema, revision, ScopeSchema } from '../contracts/scope.ts';
import type { Product, Scope, Subject } from '../contracts/scope.ts';
import { PolicyAuthoritySchema, policyRequestFields, rolePolicyDigest, RolePolicySchema } from '../contracts/policy.ts';
import type { Operation, PolicyAuthority, PolicyDecision } from '../contracts/policy.ts';
import { bindTenantSettings, ConnectionBroker, JournalHeadSchema, readOnlyGate, requireTransaction, scopeKey, scopeParts,
  tenantBinding, transaction, transactionIO, withConnection } from './postgres.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy, JournalHead, Sql } from './postgres.ts';

const AuthenticatedIdentitySchema = z.strictObject({
  channel: VerifiedSessionSchema.shape.channel,
  externalId: z.string().min(1).max(512),
  sessionId: id,
  telegram: TelegramAddressSchema.optional(),
});
export type AuthenticatedIdentity = z.infer<typeof AuthenticatedIdentitySchema>;
export type CredentialVerifier<Credential> = (credential: Credential) => Promise<AuthenticatedIdentity>;

const identityRow = z.object({
  scope_id: z.string(), actor_id: id, principal_id: id, role: PrincipalSchema.shape.role,
  epoch: z.coerce.number().pipe(revision),
});

export type DeploymentBinding = Readonly<{ environmentId: string; policyDigest: string }>;
type PrincipalOrigin = DeploymentBinding & Readonly<{ externalDigest: string }>;
const origins = new WeakMap<TenantContext, PrincipalOrigin>();

export function requirePrincipalOrigin(context: TenantContext, deployment: DeploymentBinding | undefined): PrincipalOrigin {
  const origin = origins.get(context);
  if (!origin || !deployment || origin.environmentId !== deployment.environmentId || origin.policyDigest !== deployment.policyDigest) {
    return deny('invalid_principal_binding');
  }
  return origin;
}

const membershipRow = z.object({
  role: PrincipalSchema.shape.role, active: z.boolean(), epoch: z.coerce.number().pipe(revision),
  purposes: PolicyAuthoritySchema.shape.membership.shape.purposes,
  privileges: PolicyAuthoritySchema.shape.membership.shape.privileges,
  environment_id: id.nullable(), policy_digest: digest.nullable(), now: z.date(),
});

export function receipt(decision: PolicyDecision, correlationId: string) {
  return {
    decisionId: decision.decisionId, requestDigest: decision.requestDigest, targetDigest: decision.targetDigest, correlationId,
    ...(decision.binding?.kind === 'policy_mutation' && { commandId: decision.binding.commandId }),
  };
}

export class PrincipalBindingMissing extends DomainDenial {
  constructor() { super('invalid_principal_binding'); }
}

export class PrincipalBroker<Credential> {
  readonly #mint: (session: VerifiedSession) => TenantContext;
  readonly #deployment;
  readonly #rolePolicy;
  readonly #legacyPreplanClose;
  readonly transactions: ConnectionBroker;

  constructor(private readonly pool: ConnectionPool, private readonly journal: DenialAuthority, deployment: DeploymentPolicy,
    private readonly verify: CredentialVerifier<Credential>, telegramProduct?: Product) {
    this.#rolePolicy = RolePolicySchema.parse(deployment.rolePolicy);
    this.#legacyPreplanClose = deployment.legacyPreplanClose;
    this.#deployment = Object.freeze({ environmentId: id.parse(deployment.environmentId),
      policyDigest: rolePolicyDigest(this.#rolePolicy, this.#legacyPreplanClose) });
    this.#mint = createTrustedAdapter(session => session, telegramProduct);
    this.transactions = new ConnectionBroker(pool, journal, true, {
      environmentId: this.#deployment.environmentId, rolePolicy: this.#rolePolicy,
      ...(this.#legacyPreplanClose && { legacyPreplanClose: this.#legacyPreplanClose }),
    });
  }

  get environmentId() { return this.#deployment.environmentId; }
  get policyDigest() { return this.#deployment.policyDigest; }

  async head(): Promise<JournalHead> {
    return JournalHeadSchema.parse(await transactionIO(() => this.journal.head()));
  }

  async #lock(sql: Sql, head: JournalHead) {
    const locked = await sql.query('SELECT v2.lock_open_gate($1,$2) AS ready', [String(head.sequence), head.hash]);
    if (locked.rows[0]?.ready !== true) deny('denial_authority_unavailable');
  }

  // `readOnly` resolves in a read-only snapshot without lock_open_gate's FOR SHARE: the same principal and policy
  // checks run, then the gate is checked without a lock once role and epoch are known (v2.binding, readOnlyGate).
  async resolve(credential: Credential, requestedScope: Scope, options?: { readOnly?: true }): Promise<TenantContext> {
    const readOnly = options?.readOnly === true;
    const scope = ScopeSchema.parse(requestedScope);
    const identity = AuthenticatedIdentitySchema.parse(await this.verify(credential));
    if (identity.channel === 'gogo_telegram' && (!identity.telegram || identity.telegram.userId !== identity.externalId)) {
      return deny('invalid_principal_binding');
    }
    const externalDigest = sha256(identity.externalId);
    return withConnection(this.pool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_app');
      const head = await this.head();
      if (!readOnly) await this.#lock(sql, head);
      const { rows } = await sql.query('SELECT * FROM v2.resolve_principal($1,$2,$3)', [
        identity.channel, externalDigest, scopeKey(scope),
      ]);
      if (!rows.length) throw new PrincipalBindingMissing();
      const member = identityRow.safeParse(rows[0]);
      if (rows.length !== 1 || !member.success || member.data.scope_id !== scopeKey(scope)) return deny('invalid_principal_binding');
      const { actor_id: actorId, principal_id: principalId, role, epoch } = member.data;
      // policy_facts reads the deployment for the selected member under the v2_policy role.
      await sql.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true),
        set_config('v2.root_kind', $3, true), set_config('v2.root_id', $4, true),
        set_config('v2.workspace', $5, true), set_config('v2.product', $6, true)`,
      [actorId, principalId, ...scopeParts(scope)]);
      const facts = await sql.query('SELECT environment_id, policy_digest FROM v2.policy_facts()');
      if (facts.rows.length !== 1 || facts.rows[0]?.environment_id !== this.#deployment.environmentId
          || facts.rows[0].policy_digest !== this.#deployment.policyDigest) return deny('invalid_principal_binding');
      const context = this.#mint({
        version: 1, authenticatedActorId: actorId, boundScope: scope, channel: identity.channel,
        sessionId: identity.sessionId, scopeEpoch: epoch, ...(identity.telegram && { telegram: identity.telegram }),
        selectedPrincipal: { version: 1, scope, role, subject: { actorId, principalId } },
      });
      origins.set(context, Object.freeze({ ...this.#deployment, externalDigest }));
      if (readOnly) {
        await bindTenantSettings(sql, context, { purpose: 'command', action: 'read' }, head, this.#deployment);
        if ((await sql.query(readOnlyGate)).rows[0]?.ready !== true) {
          origins.delete(context);
          return deny('denial_authority_unavailable');
        }
      }
      return context;
    }, readOnly && { readOnly: true }));
  }

  async bind(sql: Sql, context: TenantContext, request: Parameters<typeof bindTenantSettings>[2], head: JournalHead) {
    await bindTenantSettings(sql, context, request, head, this.#deployment);
  }

  async join(sql: Sql, context: TenantContext, purpose: string, action: 'read' | 'export'): Promise<JournalHead> {
    requireTransaction(sql);
    requirePrincipalOrigin(context, this.#deployment);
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
      rolePolicy: RolePolicySchema.parse(this.#rolePolicy),
      ...(this.#legacyPreplanClose && { legacyPreplanClose: this.#legacyPreplanClose }), ...(registryRow && { registryRow }),
      grants: {
        version: 1, now, policyVersion: this.#rolePolicy.policyId, denyWatermark: head.sequence,
        replayedDenyWatermark: head.sequence, grants: [], revokedGrantIds: [],
      },
    };
  }

  async recordDenial(context: TenantContext, head: JournalHead, decision: PolicyDecision, correlationId: string,
    signal: (code: 'policy_receipt_unavailable', decisionId: string) => void) {
    try {
      await this.#writeDenial(context, head, receipt(decision, correlationId), decision.operation, decision.code, decision.grant);
    } catch {
      signal('policy_receipt_unavailable', decision.decisionId);
    }
  }

  // A pre-policy refusal is attributed to an authenticated worker in the caller scope.
  // Use only the deny entry point and wait for its transaction to commit.
  async recordBrainReadDenial(context: TenantContext, callerScope: Scope,
    call: { brain: string; brainScope: Scope; correlationId: string },
    code: 'invalid_principal_binding' | 'cross_scope_resource', signal: AbortSignal, deniedSubject?: Subject): Promise<void> {
    try {
      signal.throwIfAborted();
      requireContext(context, callerScope, context.scopeEpoch);
      if (context.channel !== 'worker') deny('invalid_principal_binding');
      const request = { version: 1 as const, operation: 'evidence.read', purpose: 'reason', correlationId: call.correlationId,
        resource: { scope: call.brainScope, kind: 'brain' as const, resourceId: call.brain } };
      const { correlationId, ...fields } = policyRequestFields(request);
      // A subject-bearing digest can be recomputed without knowing the correlation ID.
      const requestDigest = canonicalDigest(deniedSubject ? { ...fields, callerScope, deniedSubject } : { ...fields, correlationId });
      const head = await this.head();
      await this.#writeDenial(context, head, {
        decisionId: randomBytes(32).toString('hex'), requestDigest,
        targetDigest: canonicalDigest(request.resource), correlationId,
      }, request.operation, code, null, signal);
    } catch (cause) {
      signal.throwIfAborted();
      throw new Error('policy_receipt_unavailable', { cause });
    }
  }

  async #writeDenial(context: TenantContext, head: JournalHead, details: ReturnType<typeof receipt>,
    operation: PolicyDecision['operation'], code: string, grant: PolicyDecision['grant'], signal?: AbortSignal) {
    await withConnection(this.pool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_app');
      await this.bind(sql, context, { purpose: 'access-control', action: 'read' }, head);
      await sql.query('SELECT v2.record_policy_denial($1,$2,$3,$4)', [details, operation, code, grant]);
    }), signal);
  }
}
