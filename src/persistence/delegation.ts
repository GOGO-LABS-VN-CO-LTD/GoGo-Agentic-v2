// #246 B1a: Owner-attested delegation envelope, the issuer service's two entries (design §5) and the consumer check.
// The issuer sends references only, signed with its pinned key; PostgreSQL re-reads every bound from authoritative
// state and commits the builder leaf and its receipt in one transaction. Replays return the committed receipt and grant
// nothing new. Builder metering re-checks the leaf's binding against the real execution request at use.
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { KeyObject } from 'node:crypto';
import {
  clampLeafExpiry, clampVerificationExpiry, delegationIssueDigest, delegationReserveDigest, delegationVerificationIssueDigest,
  DelegationIssueRequestSchema, DelegationReserveRequestSchema, issuerProof, SignedDelegationEnvelopeAnySchema,
  SignedDelegationRevokeSchema, verifyDelegationSignature, verifyIssuerProof, type DelegationIssueRequest,
  type DelegationReserveRequest,
} from '../contracts/delegation-envelope.ts';
import type { Approval, PlanVersion } from '../contracts/domain.ts';
import type { CommandAuthority } from './commands.ts';
import { g5Repo, g5Target } from '../execution/g5-installation.ts';
import type { ExecutionRequest } from '../contracts/execution.ts';
import { rolePolicyDigest, type RolePolicy } from '../contracts/policy.ts';
import { GrantRefSchema, GrantSchema } from '../contracts/expansion.ts';
import { deny, digest, GoalPathSchema, id, ProductSchema, revision, sameGoal, samePlan, SubjectSchema, timestamp, version } from '../contracts/scope.ts';
import { g5OwnerSpkiDigest, readG5OwnerKey } from './g5-owner-key.ts';
import { transaction, withConnection, type ConnectionPool, type Sql } from './postgres.ts';

const counter = z.int().nonnegative().max(Number.MAX_SAFE_INTEGER);
// The builder's usage binding, the shape builder-usage accepts: path, billing and cost center, and the leaf ref.
const UsageBindingSchema = z.strictObject({ path: GoalPathSchema, billingAccountId: id, costCenterId: id, grant: GrantRefSchema });

export const DelegationEnrollmentReceiptSchema = z.strictObject({
  version, kind: z.literal('delegation-enrollment'), environmentId: id, envelopeId: id, revision: counter,
  digest, previousDigest: digest.nullable(), revokeEpoch: counter, keyDigest: digest, enrolledAt: timestamp,
});
export const DelegationRevocationReceiptSchema = z.strictObject({
  version, kind: z.literal('delegation-revocation'), environmentId: id, envelopeId: id, revision: counter, digest,
  revokeEpoch: counter, commandId: id, keyDigest: digest, revokedAt: timestamp,
});
export const DelegationReservationSchema = z.strictObject({
  version, kind: z.literal('delegation-reservation'), environmentId: id, envelopeId: id, envelopeRevision: counter,
  envelopeDigest: digest, revokeEpoch: counter, killEpoch: counter, logicalRunId: id, windowPurpose: z.literal('run'),
  generation: revision, goal: GoalPathSchema, planId: id, planDigest: digest, approvalId: id,
  runVerdict: z.enum(['eligible', 'confirm_run']), windowId: id, inputDigest: digest, requestDigest: digest, capUnit: id,
  capAmount: counter, calls: counter, windowStartsAt: timestamp, windowEndsAt: timestamp,
});
const ClaimBindingSchema = z.strictObject({ requestId: id, leaseId: id.nullable(), leaseEpoch: counter });
// Everything the builder leaf binds to (0102 delegation_issue_state). Its digest names the leaf and is what the issuer signs.
const BindingSchema = z.strictObject({
  version, environmentId: id, envelopeDigest: digest, revokeEpoch: counter, killEpoch: counter, logicalRunId: id,
  windowPurpose: z.literal('run'), generation: revision, reservationDigest: digest, goal: GoalPathSchema, planId: id,
  planDigest: digest, approvalId: id, taskId: id, repositoryId: id, baseRevision: id, scopeEpoch: counter,
  claim: ClaimBindingSchema,
});
const LeafSchema = z.strictObject({ kind: z.literal('builder-usage'), grant: GrantSchema });
export const DelegationIssuanceReceiptSchema = z.strictObject({
  version, kind: z.literal('delegation-issuance'), binding: BindingSchema, bindingDigest: digest, preparedDigest: digest,
  leaves: z.tuple([LeafSchema]), usageBinding: UsageBindingSchema, issuedAt: timestamp,
});

const resource = z.strictObject({ kind: z.literal('usage'), scope: ProductSchema, resourceId: id });
const PreparedStateSchema = z.strictObject({
  status: z.literal('ready'), binding: BindingSchema, bindingDigest: digest,
  leafIds: z.strictObject({ builderGrantId: id, builderCapabilityId: id }),
  bounds: z.strictObject({ now: timestamp, envelopeExpiresAt: timestamp, horizon: timestamp, windowEndsAt: timestamp,
    claimExpiresAt: timestamp, builderTtlMinutes: z.int() }),
  grantor: SubjectSchema, builder: SubjectSchema, rolePolicyId: id, scope: ProductSchema,
  billingAccountId: id, costCenterId: id, builderResource: resource,
}).refine(state => canonicalDigest(state.binding) === state.bindingDigest, 'delegation_binding_digest');

const IssueResultSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('awaiting_claim'), reservation: DelegationReservationSchema }),
  z.strictObject({ status: z.literal('issued'), receipt: DelegationIssuanceReceiptSchema }),
  z.strictObject({ status: z.literal('historical'), receipt: DelegationIssuanceReceiptSchema }),
]);
export type DelegationIssueResult = z.infer<typeof IssueResultSchema>;
type Leaf = z.infer<typeof LeafSchema>;
export type PreparedLeaves = z.infer<typeof PreparedStateSchema> & { leaves: Leaf[] };
export type IssuerKey = { privateKey: KeyObject; publicKey: KeyObject };

// #246 B3: the verification leaf (0108 delegation_leaf_state 'verification'). Same binding as the builder leaf, plus
// the execution Run of the leased claim; the grant is one direct `verify` on the task for the envelope's verifier.
const VerificationLeafSchema = z.strictObject({ kind: z.literal('verification'), grant: GrantSchema });
export const DelegationVerificationReceiptSchema = z.strictObject({
  version, kind: z.literal('delegation-verification-issuance'), binding: BindingSchema, bindingDigest: digest,
  preparedDigest: digest, executionRunId: id, leaves: z.tuple([VerificationLeafSchema]), issuedAt: timestamp,
});
const VerificationStateSchema = z.strictObject({
  status: z.literal('ready'), kind: z.literal('verification'), binding: BindingSchema, bindingDigest: digest,
  executionRunId: id,
  leafIds: z.strictObject({ verifierGrantId: id, verifierCapabilityId: id }),
  bounds: z.strictObject({ now: timestamp, envelopeExpiresAt: timestamp, horizon: timestamp, windowEndsAt: timestamp,
    claimExpiresAt: timestamp, verifierTtlMinutes: z.int() }),
  grantor: SubjectSchema, verifier: SubjectSchema, rolePolicyId: id, scope: ProductSchema,
  verifierResource: z.strictObject({ kind: z.literal('task'), scope: ProductSchema, resourceId: id }),
}).refine(state => canonicalDigest(state.binding) === state.bindingDigest, 'delegation_binding_digest');
const VerificationResultSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('awaiting_claim'), reservation: DelegationReservationSchema }),
  z.strictObject({ status: z.literal('issued'), receipt: DelegationVerificationReceiptSchema }),
  z.strictObject({ status: z.literal('historical'), receipt: DelegationVerificationReceiptSchema }),
]);
export type DelegationVerificationResult = z.infer<typeof VerificationResultSchema>;
export type PreparedVerification = z.infer<typeof VerificationStateSchema> & { leaves: [z.infer<typeof VerificationLeafSchema>] };

function verificationLeafBody(state: z.infer<typeof VerificationStateSchema>) {
  const expiresAt = clampVerificationExpiry(state.bounds);
  if (expiresAt === null) throw new Error('delegation_leaf_expired');
  return GrantSchema.parse({
    version: 1, kind: 'direct', grantId: state.leafIds.verifierGrantId,
    revision: 1, revokeEpoch: 0, policyVersion: state.rolePolicyId, grantor: state.grantor,
    grantee: state.verifier, granteeScope: state.scope,
    issuedAt: state.bounds.now, expiresAt, delegationAllowed: false,
    capability: {
      version: 1, capabilityId: state.leafIds.verifierCapabilityId,
      action: 'verify', resource: state.verifierResource, purpose: 'verify', exportAllowed: false,
    },
  });
}

/** Commission attests an Owner-signed envelope (`tools/g5-owner-sign.ts enroll-delegation`) against the enrolled pin. */
export async function enrollDelegationEnvelope(provision: ConnectionPool, input: unknown, activeRolePolicy: RolePolicy) {
  // B3: version 2 adds the qa-verify verifier; the claims' version picks the schema, and 0108 re-checks the verifier.
  const proof = SignedDelegationEnvelopeAnySchema.parse(input);
  // The signed rolePolicyId becomes every leaf's policyVersion: it must name the deployment's active role policy,
  // whose digest the SQL entry compares with the deployment row.
  if (activeRolePolicy.policyId !== proof.claims.rolePolicyId
      || rolePolicyDigest(activeRolePolicy) !== proof.claims.policyDigest) throw new Error('delegation_role_policy');
  return withConnection(provision, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const key = await readG5OwnerKey(sql, proof.claims.environmentId);
    const keyDigest = g5OwnerSpkiDigest(key);
    if (proof.claims.ownerKeyDigest !== keyDigest || !verifyDelegationSignature(proof, key)) {
      throw new Error('delegation_signature');
    }
    const { rows } = await sql.query('SELECT v2.enroll_delegation_envelope($1,$2,$3) AS receipt',
      [proof.claims, proof.signature, keyDigest]);
    return DelegationEnrollmentReceiptSchema.parse(rows[0]?.receipt);
  }));
}

/** The control login attests an Owner-signed revoke for the active digest and epoch. */
export async function revokeDelegationEnvelope(control: ConnectionPool, input: unknown) {
  const proof = SignedDelegationRevokeSchema.parse(input);
  return withConnection(control, client => transaction(client, async sql => {
    // The pin is readable by the control login itself; the entry is reached as v2_runtime_admin.
    const key = await readG5OwnerKey(sql, proof.claims.environmentId);
    if (!verifyDelegationSignature(proof, key)) throw new Error('delegation_signature');
    await sql.query('SET LOCAL ROLE v2_runtime_admin');
    const { rows } = await sql.query('SELECT v2.revoke_delegation_envelope($1,$2,$3) AS receipt',
      [proof.claims, proof.signature, g5OwnerSpkiDigest(key)]);
    return DelegationRevocationReceiptSchema.parse(rows[0]?.receipt);
  }));
}

function leafBody(state: z.infer<typeof PreparedStateSchema>) {
  const expiresAt = clampLeafExpiry(state.bounds);
  if (expiresAt === null) throw new Error('delegation_leaf_expired');
  // IDs come from the binding digest: a retried preparation for the same claim and lease epoch names the same leaf.
  return GrantSchema.parse({
    version: 1, kind: 'direct', grantId: state.leafIds.builderGrantId,
    revision: 1, revokeEpoch: 0, policyVersion: state.rolePolicyId, grantor: state.grantor,
    grantee: state.builder, granteeScope: state.scope,
    issuedAt: state.bounds.now, expiresAt, delegationAllowed: false,
    capability: {
      version: 1, capabilityId: state.leafIds.builderCapabilityId,
      action: 'append', resource: state.builderResource,
      purpose: 'metering', exportAllowed: false,
    },
  });
}

const DelegationEnvelopePin = z.object({ roles: z.array(z.object({ role: id, keyDigest: digest })) });

type Decision = { approvalId: string; planDigest: string; executionVerdict: 'eligible' | 'queued' | 'confirm_run' | 'blocked';
  target: { repositoryId: number; repositoryFullName: string; installationId: number; alias: string; baseRef: string; baseRevision: string } };
type ReadDecision = (goal: DelegationReserveRequest['goal']) => Promise<Decision>;

/** Bind the pilot's live execution policy and the inspected workspace at service composition time. */
export function pilotDelegationDecision(
  loadApproved: (goal: DelegationReserveRequest['goal']) => Promise<{ plan: PlanVersion; approval: Approval }>,
  reviewExecution: NonNullable<CommandAuthority['reviewExecution']>,
  readWorkspace: (goal: DelegationReserveRequest['goal'], plan: PlanVersion) => Promise<Decision['target']>,
): ReadDecision {
  return async goal => {
    const { plan, approval } = await loadApproved(goal);
    if (!sameGoal(goal, plan.path) || !samePlan(approval.path, plan.path)
        || approval.decision !== 'approve' || approval.taskId !== null || approval.planDigest !== planDigest(plan)
        || approval.scopeEpoch !== plan.scopeEpoch || approval.planRevision !== plan.revision) throw new Error('delegation_approval_stale');
    const target = await readWorkspace(goal, plan);
    if (target.repositoryId !== g5Repo.id || target.repositoryFullName !== g5Repo.full_name
        || target.installationId !== g5Target.installationId) throw new Error('delegation_target_unbound');
    return { approvalId: approval.approvalId, planDigest: approval.planDigest,
      executionVerdict: await reviewExecution(goal, plan, approval), target };
  };
}

// Constructed by the service with its deployment policy and workspace target resolver. Neither is an RPC input.
export class DelegationIssuer {
  constructor(private readonly pool: ConnectionPool, private readonly key: IssuerKey,
    private readonly attestor: ConnectionPool, private readonly readDecision: ReadDecision) {}

  async reserve(input: DelegationReserveRequest) {
    const reference = DelegationReserveRequestSchema.parse(input);
    const decision = await this.readDecision(reference.goal);
    if (decision.executionVerdict !== 'eligible' && decision.executionVerdict !== 'confirm_run') throw new Error('delegation_run_unconfirmed');
    const request = { ...reference, ...structuredClone(decision) };
    const digestValue = delegationReserveDigest(request);
    const proof = issuerProof(digestValue, this.key);
    return this.verified(request, digestValue, proof, async sql => {
      const { rows } = await sql.query('SELECT v2.reserve_delegation($1,$2) AS receipt', [request, proof]);
      return DelegationReservationSchema.parse(rows[0]?.receipt);
    });
  }

  /** Reads the authoritative binding and builds the builder grant; nothing is granted until commitLeaves. */
  async prepareLeaves(input: DelegationIssueRequest): Promise<PreparedLeaves> {
    const prepared = await this.context(input);
    if (prepared.status !== 'ready') throw new Error('delegation_not_ready:' + prepared.status);
    return prepared;
  }

  /** Signs the prepared binding digest and the grant. SQL recomputes the binding under lock and refuses a stale one. */
  async commitLeaves(input: DelegationIssueRequest, prepared: PreparedLeaves): Promise<DelegationIssueResult> {
    const request = DelegationIssueRequestSchema.parse(input);
    const builder = prepared.leaves.find(leaf => leaf.kind === 'builder-usage');
    if (prepared.leaves.length !== 1 || !builder) throw new Error('delegation_leaf_binding');
    const bindingDigest = prepared.bindingDigest;
    const grant = GrantSchema.parse(builder.grant);
    const digestValue = delegationIssueDigest(bindingDigest, [grant]);
    const proof = issuerProof(digestValue, this.key);
    return this.verified(request, digestValue, proof, async sql => IssueResultSchema.parse((await sql.query(
      'SELECT v2.issue_delegated_leaves($1,$2,$3,$4) AS result',
      [request, bindingDigest, grant, proof])).rows[0]?.result));
  }

  /** awaiting_claim without a live claim; a replay or a retired issuance returns its committed receipt only. */
  async issue(input: DelegationIssueRequest): Promise<DelegationIssueResult> {
    const prepared = await this.context(input);
    return prepared.status === 'ready' ? this.commitLeaves(input, prepared) : prepared;
  }

  /** B3: reads the authoritative binding of the leased claim and builds the verifier's leaf; nothing is granted yet. */
  async prepareVerification(input: DelegationIssueRequest): Promise<PreparedVerification> {
    const prepared = await this.verificationContext(input);
    if (!('kind' in prepared)) throw new Error('delegation_not_ready:' + prepared.status);
    return prepared;
  }

  /** B3: signs the binding, the execution Run and the leaf; SQL recomputes the binding under lock (0108). */
  async commitVerification(input: DelegationIssueRequest, prepared: PreparedVerification): Promise<DelegationVerificationResult> {
    const request = DelegationIssueRequestSchema.parse(input);
    const leaf = prepared.leaves[0];
    if (prepared.leaves.length !== 1 || leaf.kind !== 'verification') throw new Error('delegation_leaf_binding');
    const grant = GrantSchema.parse(leaf.grant);
    const digestValue = delegationVerificationIssueDigest(prepared.bindingDigest, prepared.executionRunId, [grant]);
    const proof = issuerProof(digestValue, this.key);
    return this.verified(request, digestValue, proof, async sql => VerificationResultSchema.parse((await sql.query(
      'SELECT v2.issue_delegated_verification($1,$2,$3,$4) AS result',
      [request, prepared.bindingDigest, grant, proof])).rows[0]?.result));
  }

  /**
   * B3: one verification leaf for the independent verifier per live claim, reservation and epoch. awaiting_claim
   * without a claim; a v1 envelope, a stale binding or a closed window raise; a replay returns the committed receipt.
   */
  async issueVerification(input: DelegationIssueRequest): Promise<DelegationVerificationResult> {
    const prepared = await this.verificationContext(input);
    return 'kind' in prepared ? this.commitVerification(input, prepared) : prepared;
  }

  private async verificationContext(input: DelegationIssueRequest): Promise<DelegationVerificationResult | PreparedVerification> {
    const request = DelegationIssueRequestSchema.parse(input);
    const context = await this.call(async sql =>
      (await sql.query('SELECT v2.delegation_verification_context($1) AS context', [request])).rows[0]?.context);
    if (!z.object({ status: z.literal('ready') }).safeParse(context).success) return VerificationResultSchema.parse(context);
    const state = VerificationStateSchema.parse(context);
    return { ...state, leaves: [{ kind: 'verification', grant: verificationLeafBody(state) }] };
  }

  private async context(input: DelegationIssueRequest): Promise<DelegationIssueResult | PreparedLeaves> {
    const request = DelegationIssueRequestSchema.parse(input);
    const context = await this.call(async sql =>
      (await sql.query('SELECT v2.delegation_issue_context($1) AS context', [request])).rows[0]?.context);
    if (!z.object({ status: z.literal('ready') }).safeParse(context).success) return IssueResultSchema.parse(context);
    const state = PreparedStateSchema.parse(context);
    return { ...state, leaves: [
      { kind: 'builder-usage', grant: leafBody(state) },
    ] };
  }

  private async verified<T>(request: { environmentId: string; envelopeId: string }, digestValue: string,
    proof: ReturnType<typeof issuerProof>, work: (sql: Sql) => Promise<T>) {
    const { rows } = await withConnection(this.pool, sql => sql.query(`SELECT claims FROM v2.delegation_envelopes
      WHERE environment_id=$1 AND envelope_id=$2 ORDER BY revision DESC LIMIT 1`, [request.environmentId, request.envelopeId]));
    const pin = DelegationEnvelopePin.parse(rows[0]?.claims).roles.find(role => role.role === 'issuer')?.keyDigest;
    if (!pin || !verifyIssuerProof(digestValue, proof, pin)) throw new Error('delegation_issuer_key');
    return withConnection(this.attestor, client => transaction(client, work));
  }

  private call<T>(work: (sql: Sql) => Promise<T>) {
    return withConnection(this.pool, client => transaction(client, work));
  }
}

const ProofRowSchema = z.strictObject({ digest, spki: z.string().min(1), signature: z.string().min(1) });
const UsageCheckSchema = z.discriminatedUnion('ok', [
  z.strictObject({ ok: z.literal(false), reason: id }),
  z.strictObject({ ok: z.literal(true), keyDigest: digest, reservation: ProofRowSchema, issuance: ProofRowSchema }),
]);

export const isDelegatedLeaf = (grantId: string) => grantId.startsWith('dlg-');

/**
 * The consumer half of a delegated builder-usage leaf, run inside the caller's metering transaction before the
 * policy gate. `reservation` requires the leaf's whole binding to be current for this exact execution request;
 * `settlement` requires only that the leaf was issued for this claim, lease epoch and task. Both verify the issuer's
 * Ed25519 proofs against the key the envelope pins.
 */
export async function checkDelegatedUsage(sql: Sql, grantId: string, request: ExecutionRequest,
  mode: 'reservation' | 'settlement') {
  const { rows } = await sql.query('SELECT v2.delegated_usage_check($1,$2,$3) AS result', [grantId, request, mode]);
  const result = UsageCheckSchema.parse(rows[0]?.result);
  if (!result.ok) return deny(result.reason);
  const proof = (row: z.infer<typeof ProofRowSchema>) => ({
    spki: Buffer.from(row.spki, 'base64').toString('base64url'), signature: row.signature });
  if (!verifyIssuerProof(result.reservation.digest, proof(result.reservation), result.keyDigest)
      || !verifyIssuerProof(result.issuance.digest, proof(result.issuance), result.keyDigest)) {
    return deny('delegation_issuer_proof');
  }
}
