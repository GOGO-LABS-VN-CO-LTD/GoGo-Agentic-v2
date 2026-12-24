import { verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { deploymentTransitionBytes, TelegramTransitionBaselineSchema,
  type SignedDeploymentTransition, type SignedTelegramTransition } from '../contracts/deployment-transition.ts';
import { canonicalDigest, planBytes, sha256 } from '../contracts/digests.ts';
import { pilotRolePolicy } from '../contracts/g5-pilot-policy.ts';
import { EventSchema, GoalSchema, PlanVersionSchema } from '../contracts/domain.ts';
import { OPERATION_REGISTRY, OperationSchema, rolePolicyDigest, type RolePolicy } from '../contracts/policy.ts';
import { sameGoal, samePlan, sameSubject, type GoalPath, type Subject } from '../contracts/scope.ts';
import { opaqueWorkflowId } from '../temporal/wire.ts';
import { latestPlanDecision, pilotRequestNamespace, runRenewalRoots, workflowKey } from './commands.ts';
import { g5OwnerSpkiDigest, g5WorkerSpkiDigest, readG5OwnerKey, requireG5WorkerKeyPin } from './g5-owner-key.ts';
import { type ConnectionPool, type Sql, checkDefaultMigrationHistory, scopeKey, transaction, withConnection } from './postgres.ts';

export class DeploymentTransitionDenied extends Error {}

function requireTransition(condition: unknown, code: string): asserts condition {
  if (!condition) throw new DeploymentTransitionDenied(code);
}

// #440 expanded the registry as well as the pilot allowlist. Reconstruct the
// historical registry so an installed pre-#440 digest can match the source bundle.
export function legacyDeploymentPolicyDigest(policy: RolePolicy) {
  const registry = OPERATION_REGISTRY.map(row => row.operationId === 'grant.issue_root'
    ? { ...row, resourceKinds: row.resourceKinds.filter(kind => kind !== 'usage') } : row);
  return canonicalDigest({ policy, registry });
}

export function requireDeploymentPolicyDelta(source: RolePolicy, target: RolePolicy) {
  const root = source.operations.find(row => row.operationId === 'grant.issue_root');
  const rootOperation = OPERATION_REGISTRY.find(row => row.operationId === 'grant.issue_root')!;
  const usage = OPERATION_REGISTRY.find(row => row.operationId === 'usage.append')!;
  requireTransition(source.policyId === 'g5-macmini-pilot' && root && canonicalDigest(root) === canonicalDigest({
    ...rootOperation, channels: ['cli'], roles: ['owner'], purposes: ['access-control'],
    resourceKinds: ['agent', 'repository'], sharedRead: false,
  }) && !source.operations.some(row => row.operationId === usage.operationId), 'transition_policy_delta');
  const expected: RolePolicy = { ...source, operations: [
    ...source.operations.map(row => row === root ? OperationSchema.parse({ ...root, resourceKinds: ['agent', 'repository', 'task', 'usage'] }) : row),
    { ...usage, channels: ['worker'], roles: ['service'], purposes: ['metering'], resourceKinds: ['usage'], sharedRead: false },
  ] };
  const ordered = (policy: RolePolicy) => ({ ...policy, operations: policy.operations.toSorted((a, b) =>
    a.operationId.localeCompare(b.operationId)) });
  requireTransition(canonicalDigest(ordered(expected)) === canonicalDigest(ordered(target)), 'transition_policy_delta');
}

const receiptSchema = z.object({
  receiptId: z.string(), environmentId: z.string(), nonce: z.string(),
  fromPolicyDigest: z.string(), toPolicyDigest: z.string(), committedAt: z.date(),
});

const receiptColumns = `receipt_id AS "receiptId", environment_id AS "environmentId", nonce,
  from_policy_digest AS "fromPolicyDigest", to_policy_digest AS "toPolicyDigest", committed_at AS "committedAt"`;

type TransitionIdentity = { subject: Subject; epoch: number; externalId: string };

type TransitionBaseline = {
  environmentId: string;
  path: GoalPath;
  runId: string;
  releaseSha: string;
  sourcePolicy: RolePolicy;
  targetPolicy: RolePolicy;
  identities: { owner: TransitionIdentity; worker: TransitionIdentity };
  workerKey: KeyObject;
  journalHead: () => Promise<{ sequence: number; hash: string }>;
};

async function checkTransitionIdentities(sql: Sql, scope: string, identities: TransitionBaseline['identities']) {
  for (const [name, channel, role] of [['owner', 'cli', 'owner'], ['worker', 'worker', 'service']] as const) {
    const { subject, epoch, externalId } = identities[name];
    const identity = await sql.query(`SELECT 1 FROM v2.memberships m JOIN v2.identity_bindings i
      USING (scope_id,principal_id,actor_id,epoch)
      WHERE (m.scope_id,m.principal_id,m.actor_id,m.epoch,m.role,i.channel,i.external_digest)=($1,$2,$3,$4,$5,$6,$7)
        AND m.active AND i.active AND i.named_by IS NULL`,
    [scope, subject.principalId, subject.actorId, epoch, role, channel, sha256(externalId)]);
    requireTransition(identity.rows.length === 1, 'transition_identity_binding');
  }
}

async function checkGoalBaseline(sql: Sql, baseline: TransitionBaseline, { claims }: SignedDeploymentTransition) {
  await sql.query('SELECT v2.freeze_deployment_transition_baseline()');
  const { rows } = await sql.query(`SELECT g.scope_id,g.goal_id,g.body,h.plan_id,h.workflow_phase,h.workflow_key,
    h.workflow_lineage,h.workflow_fenced,h.recovery_readback,h.recovery_generation,h.scope_epoch,h.admission_open,
    h.workflow_terminal_pending,h.workflow_needs_reconciliation,h.intake_digest,h.sequence,h.workflow_sequence
    FROM v2.goals g LEFT JOIN v2.goal_heads h USING (scope_id,goal_id)
    WHERE h.workflow_phase IS NULL OR h.workflow_phase NOT IN ('completed','cancelled','abandoned')
      OR h.workflow_terminal_pending LIMIT 2`);
  const [row] = rows;
  const { path, environmentId } = baseline;
  const scope = scopeKey(path.scope);
  const key = workflowKey(environmentId, path);
  requireTransition(rows.length === 1 && row?.scope_id === scope && row.goal_id === claims.goalId
    && claims.goalId === path.goalId && row.workflow_key === key && opaqueWorkflowId(key) === claims.workflowId
    && claims.logicalRunId === claims.workflowId && row.workflow_lineage === claims.workflowLineage
    && Number(row.recovery_generation) === claims.expectedGeneration, 'transition_goal_lineage');
  const goal = GoalSchema.parse(row.body);
  requireTransition(goal.environmentId === environmentId && sameGoal(goal.path, path)
    && sameSubject(goal.owner, baseline.identities.owner.subject) && row.plan_id && row.workflow_phase === 'executing'
    && row.admission_open && row.sequence === row.workflow_sequence && !row.workflow_fenced && !row.recovery_readback
    && !row.workflow_terminal_pending && !row.workflow_needs_reconciliation && !row.intake_digest,
    'transition_goal_baseline');

  requireTransition(Object.values(baseline.identities).every(identity => identity.epoch === Number(row.scope_epoch)),
    'transition_identity_binding');
  await checkTransitionIdentities(sql, scope, baseline.identities);

  const keys = [scope, path.goalId];
  const { rows: bindings } = await sql.query(`SELECT environment_id,request_namespace,request_id,create_command_id
    FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)`, keys);
  const create = await sql.query(`SELECT body FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2)
    AND body->>'sequence'='1' AND body->>'kind'='goal_phase'`, keys);
  requireTransition(create.rows.length === 1, 'transition_create_receipt');
  const event = EventSchema.parse(create.rows[0]?.body);
  requireTransition(sameGoal(event.path, path) && event.reference.evidenceId === path.goalId
    && event.reference.digest === canonicalDigest(goal), 'transition_create_receipt');
  const [binding] = bindings;
  requireTransition(binding ? bindings.length === 1 && binding.environment_id === environmentId
    && binding.request_namespace === pilotRequestNamespace && binding.request_id === claims.runId
    && binding.create_command_id === event.commandId
    : path.goalId === 'g5-' + canonicalDigest({ scope: path.scope, runId: claims.runId }), 'transition_request_binding');

  const planPath = { ...path, planId: z.string().parse(row.plan_id) };
  const { rows: plans } = await sql.query(`SELECT digest,body,canonical_bytes FROM v2.plan_versions
    WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, [...keys, planPath.planId]);
  const plan = PlanVersionSchema.parse(plans[0]?.body);
  const bytes = planBytes(plan);
  const approval = await latestPlanDecision(sql, planPath);
  requireTransition(samePlan(plan.path, planPath) && plan.scopeEpoch === Number(row.scope_epoch)
    && plans[0]?.digest === claims.planDigest && plans[0].canonical_bytes === bytes && sha256(bytes) === claims.planDigest
    && approval?.decision === 'approve' && samePlan(approval.path, planPath) && approval.approvalId === claims.approvalId
    && sameSubject(approval.owner, goal.owner) && approval.planRevision === plan.revision
    && approval.planDigest === claims.planDigest && approval.scopeEpoch === plan.scopeEpoch
    && approval.effectiveConfigDigest === plan.effectiveConfigDigest
    && approval.grantSnapshotDigest === plan.grantSnapshotDigest, 'transition_plan_approval');

  const roots = runRenewalRoots(plan, approval);
  const requiredRoots = ['approval', 'agent', 'repository'].map(kind => {
    const refs = roots.filter(root => root.kind === kind).map(root => root.ref);
    const unique = [...new Map(refs.map(ref => [canonicalDigest(ref), ref])).values()];
    requireTransition(unique.length === 1, 'transition_renewal_roots');
    return { kind, ref: unique[0]! };
  });
  // A reused root can already have a successor under an earlier plan or approval.
  // The renewal reader cannot follow that edge and the predecessor cannot fork.
  const edges = await sql.query(`SELECT 1 FROM v2.run_renewals
    WHERE scope_id=$1 AND predecessor=ANY($2::text[])
      AND (environment_id,goal_id,plan_digest,approval_id,policy_digest) IS DISTINCT FROM
        ($3::text,$4::text,$5::text,$6::text,$7::text) LIMIT 1`,
  [scope, requiredRoots.map(({ ref }) => ref.grantId), environmentId, path.goalId, claims.planDigest, claims.approvalId, claims.toPolicyDigest]);
  requireTransition(edges.rows.length === 0, 'transition_renewal_chain');
  for (const { kind, ref } of requiredRoots) {
    const { rows: [root] } = await sql.query(
      'SELECT v2.deployment_transition_renewal_root($1,$2,$3,$4,$5,$6,$7,$8) AS valid',
      [...keys, kind, ref.grantId, ref.revision, ref.revokeEpoch, plan, approval]);
    requireTransition(root?.valid === true, 'transition_renewal_roots');
  }
}

type TransitionCustody = Pick<TransitionBaseline, 'environmentId' | 'workerKey' | 'journalHead'>;

async function lockTransition(sql: Sql, custody: TransitionCustody) {
  await sql.query('SET LOCAL ROLE v2_provision');
  const { rows: [gate] } = await sql.query('SELECT * FROM v2.lock_deployment_transition_gate()');
  const head = await custody.journalHead();
  requireTransition(gate?.is_open && !gate.pending && !gate.restore_required && gate.proof
    && Number(gate.watermark) === head.sequence && gate.head === head.hash, 'transition_recovery_gate');
  const key = await readG5OwnerKey(sql, custody.environmentId);
  await requireG5WorkerKeyPin(sql, custody.environmentId, custody.workerKey);
  return { key, head };
}

async function commitTransition(sql: Sql, claims: SignedDeploymentTransition['claims'] | SignedTelegramTransition['claims'],
  receiptId: string) {
  const digests = [claims.fromPolicyDigest, claims.toPolicyDigest];
  const updated = await sql.query(`UPDATE v2.deployment SET policy_digest=$3
    WHERE singleton AND environment_id=$1 AND policy_digest=$2`, [claims.environmentId, ...digests]);
  requireTransition(updated.rowCount === 1, 'transition_deployment_binding');
  const committed = await sql.query(`INSERT INTO v2.deployment_transition_receipts
    (environment_id,nonce,receipt_id,from_policy_digest,to_policy_digest) VALUES ($1,$2,$3,$4,$5)
    RETURNING ${receiptColumns}`, [claims.environmentId, claims.nonce, receiptId, ...digests]);
  return receiptSchema.parse(committed.rows[0]);
}

async function transitionReceipt(sql: Sql, claims: SignedDeploymentTransition['claims'] | SignedTelegramTransition['claims']) {
  const { rows: [row] } = await sql.query(`SELECT ${receiptColumns} FROM v2.deployment_transition_receipts
    WHERE (environment_id,nonce)=($1,$2)`, [claims.environmentId, claims.nonce]);
  return row === undefined ? undefined : receiptSchema.parse(row);
}

export async function transitionDeployment(pool: ConnectionPool, baseline: TransitionBaseline, proof: SignedDeploymentTransition) {
  const { claims, signature } = proof;
  const bytes = deploymentTransitionBytes(claims);
  const receiptId = sha256(bytes);
  requireTransition(claims.environmentId === baseline.environmentId && claims.runId === baseline.runId,
    'transition_environment_run');
  requireTransition(claims.releaseSha === baseline.releaseSha, 'transition_release');
  requireTransition([rolePolicyDigest(baseline.sourcePolicy), legacyDeploymentPolicyDigest(baseline.sourcePolicy)].includes(claims.fromPolicyDigest)
    && claims.toPolicyDigest === rolePolicyDigest(baseline.targetPolicy), 'transition_policy_digest');
  requireDeploymentPolicyDelta(baseline.sourcePolicy, baseline.targetPolicy);

  return withConnection(pool, client => transaction(client, async sql => {
    const { key } = await lockTransition(sql, baseline);
    requireTransition(verify(null, bytes, key, Buffer.from(signature, 'base64url')), 'transition_owner_signature');

    const saved = await transitionReceipt(sql, claims);
    if (saved) {
      requireTransition(saved.receiptId === receiptId, 'transition_nonce_conflict');
      return saved;
    }
    requireTransition(Date.parse(claims.expiresAt) > Date.now(), 'transition_expired');
    const { rows: [deployment] } = await sql.query('SELECT environment_id,policy_digest FROM v2.deployment WHERE singleton');
    requireTransition(deployment?.environment_id === claims.environmentId
      && deployment.policy_digest === claims.fromPolicyDigest, 'transition_deployment_binding');
    await checkGoalBaseline(sql, baseline, proof);
    return commitTransition(sql, claims, receiptId);
  }));
}

// Owner-signed steps, one profile at a time: the pilot default gains Telegram review (v3), then v3 gains the four
// whole-plan Telegram decisions (#12/#356). Any other pair, a skip or a rollback is refused.
const telegramPolicySteps = [[undefined, 'telegram-v3'], ['telegram-v3', 'telegram-callback-v1']] as const;

export function requireTelegramPolicyPair(source: RolePolicy, target: RolePolicy) {
  const [from, to] = [rolePolicyDigest(source), rolePolicyDigest(target)];
  requireTransition(telegramPolicySteps.some(([before, after]) =>
    from === rolePolicyDigest(pilotRolePolicy(before)) && to === rolePolicyDigest(pilotRolePolicy(after))),
  'transition_policy_delta');
}

type TelegramCustody = TransitionCustody & {
  scopeId: string; identities: TransitionBaseline['identities']; requireClosed: () => Promise<void>;
};

export async function transitionMigrationDigest(sql: Sql) {
  await checkDefaultMigrationHistory(sql, true);
  return canonicalDigest((await sql.query('SELECT ordinal, name, digest FROM public.v2_migration_history ORDER BY ordinal')).rows);
}

async function telegramBaseline(sql: Sql, custody: TelegramCustody, { key, head }: Awaited<ReturnType<typeof lockTransition>>) {
  await sql.query('SELECT v2.freeze_telegram_transition_baseline()');
  await checkTransitionIdentities(sql, custody.scopeId, custody.identities);
  const { rows: [row] } = await sql.query('SELECT * FROM v2.telegram_transition_checkpoint($1,$2)',
    [custody.environmentId, custody.scopeId]);
  requireTransition(row?.drained === true, 'transition_lanes_active');
  return TelegramTransitionBaselineSchema.parse({
    scopeId: custody.scopeId, ownerKeyDigest: g5OwnerSpkiDigest(key), workerKeyDigest: g5WorkerSpkiDigest(custody.workerKey),
    migrationDigest: await transitionMigrationDigest(sql), receiptCount: row.receipt_count, journal: head,
  });
}

async function withTelegramCheckpoint<T>(pool: ConnectionPool, custody: TelegramCustody,
  work: (sql: Sql, locked: Awaited<ReturnType<typeof lockTransition>>) => Promise<T>) {
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SELECT pg_advisory_xact_lock(171, 1)');
    const locked = await lockTransition(sql, custody);
    await custody.requireClosed();
    return work(sql, locked);
  }));
}

async function requireTelegramDeployment(sql: Sql, environmentId: string, policyDigest: string) {
  const { rows: [deployment] } = await sql.query('SELECT environment_id,policy_digest FROM v2.deployment WHERE singleton');
  requireTransition(deployment?.environment_id === environmentId
    && deployment.policy_digest === policyDigest, 'transition_deployment_binding');
}

export function readTelegramBaseline(pool: ConnectionPool, custody: TelegramCustody, policyDigest: string) {
  return withTelegramCheckpoint(pool, custody, async (sql, locked) => {
    await requireTelegramDeployment(sql, custody.environmentId, policyDigest);
    return telegramBaseline(sql, custody, locked);
  });
}

async function requireTelegramReceipt(sql: Sql, proof: SignedTelegramTransition) {
  const { claims } = proof;
  const saved = await transitionReceipt(sql, claims);
  requireTransition(saved?.receiptId === sha256(deploymentTransitionBytes(claims))
    && saved.fromPolicyDigest === claims.fromPolicyDigest
    && saved.toPolicyDigest === claims.toPolicyDigest, 'transition_receipt');
  await requireTelegramDeployment(sql, claims.environmentId, claims.toPolicyDigest);
  return saved;
}

export function verifyTelegramTransitionSignature(proof: SignedTelegramTransition, key: KeyObject) {
  requireTransition(verify(null, deploymentTransitionBytes(proof.claims), key,
    Buffer.from(proof.signature, 'base64url')), 'transition_owner_signature');
}

export async function readTelegramTransitionReceipt(sql: Sql, proof: SignedTelegramTransition) {
  verifyTelegramTransitionSignature(proof, await readG5OwnerKey(sql, proof.claims.environmentId));
  return requireTelegramReceipt(sql, proof);
}

export function transitionTelegramPolicy(pool: ConnectionPool, custody: TelegramCustody, proof: SignedTelegramTransition,
  effects: { beforeCommit: () => Promise<void> } | { activate: () => Promise<void> }) {
  const activate = 'activate' in effects ? effects.activate : undefined;
  const { claims } = proof;
  requireTransition(claims.environmentId === custody.environmentId && claims.baseline.scopeId === custody.scopeId,
    'transition_environment_scope');
  return withTelegramCheckpoint(pool, custody, async (sql, locked) => {
    verifyTelegramTransitionSignature(proof, locked.key);
    const existing = await transitionReceipt(sql, claims);
    const saved = existing || activate ? await requireTelegramReceipt(sql, proof) : undefined;
    if (!saved) {
      requireTransition(Date.parse(claims.expiresAt) > Date.now(), 'transition_expired');
      await requireTelegramDeployment(sql, claims.environmentId, claims.fromPolicyDigest);
    }
    const baseline = await telegramBaseline(sql, custody, locked);
    requireTransition(canonicalDigest(baseline) === canonicalDigest(claims.baseline), 'transition_baseline_drift');
    await custody.requireClosed();
    if (saved) {
      await activate?.();
      return saved;
    }
    if ('beforeCommit' in effects) await effects.beforeCommit();
    await custody.requireClosed();
    return commitTransition(sql, claims, sha256(deploymentTransitionBytes(claims)));
  });
}
