import { verify } from 'node:crypto';
import { z } from 'zod';
import {
  callerGrantOperations, callerGrantRef, callerGrantReissueBytes, CallerGrantReissueReceiptSchema, callerGrantSuccessorId,
  isCurrentCallerGrantReissueReceipt, matchesCallerGrant, matchesPriorCallerReceipt, NewCallerGrantReissueClaimsSchema,
  NewCallerGrantReissueReceiptSchema,
  type CallerGrant, type CallerGrantOperation, type CallerGrantReissueClaims, type CallerGrantReissueReceipt,
  type SignedCallerGrantReissue,
} from '../contracts/caller-grant-reissue.ts';
import { canonicalDigest, planBytes, sha256 } from '../contracts/digests.ts';
import { GoalSchema, PlanVersionSchema } from '../contracts/domain.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { sameGoal, samePlan, sameScope, sameSubject } from '../contracts/scope.ts';
import { opaqueWorkflowId } from '../temporal/wire.ts';
import { databaseTime, goalKey, latestPlanDecision, pilotRequestNamespace, workflowKey } from './commands.ts';
import { readG5OwnerKey } from './g5-owner-key.ts';
import { bindTenantSettings, type ConnectionPool, type JournalHead, type Sql, transaction, withConnection } from './postgres.ts';

export class CallerGrantReissueDenied extends Error {}

function requireReissue(condition: unknown, code: string): asserts condition {
  if (!condition) throw new CallerGrantReissueDenied(code);
}

async function requireCurrentGoal(sql: Sql, claims: CallerGrantReissueClaims, approvalCutoff: Date) {
  const { path, environmentId, owner, ownerEpoch, runId } = claims;
  const keys = goalKey(path);
  // Keep the recovery gate → Goal lock order. A busy projection must retry.
  const { rows: [head] } = await sql.query(`SELECT g.body,h.workflow_key,h.workflow_lineage,h.recovery_generation,h.scope_epoch,
    h.plan_id,h.workflow_phase,h.admission_open,h.workflow_terminal_pending,h.workflow_fenced,
    h.recovery_readback,h.workflow_needs_reconciliation,h.sequence,h.workflow_sequence,h.intake_digest
    FROM v2.goals g JOIN v2.goal_heads h USING (scope_id,goal_id)
    WHERE (g.scope_id,g.goal_id)=($1,$2) FOR UPDATE OF h NOWAIT`, [...keys]);
  const goal = GoalSchema.safeParse(head?.body).data;
  const key = workflowKey(environmentId, path);
  requireReissue(goal && goal.environmentId === environmentId && sameGoal(goal.path, path) && sameSubject(goal.owner, owner)
    && head?.workflow_key === key && claims.logicalRunId === opaqueWorkflowId(key)
    && head.workflow_lineage === claims.workflowLineage && Number(head.recovery_generation) === claims.expectedGeneration
    && Number(head.scope_epoch) === ownerEpoch && head.plan_id === path.planId && head.workflow_phase === 'executing'
    && head.admission_open && !head.workflow_terminal_pending && !head.workflow_fenced && !head.recovery_readback
    && !head.workflow_needs_reconciliation && !head.intake_digest && head.sequence === head.workflow_sequence, 'caller_reissue_goal_head');

  const { rows: bindings } = await sql.query(`SELECT environment_id,request_namespace,request_id
    FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)`, [...keys]);
  // A legacy RUN can be reissued before prepare --bind-legacy.
  requireReissue(bindings.length === 0 || (bindings.length === 1 && bindings[0]?.environment_id === environmentId
    && bindings[0].request_namespace === pilotRequestNamespace && bindings[0].request_id === runId), 'caller_reissue_run_binding');
  const { rows: [row] } = await sql.query(`SELECT body,digest,canonical_bytes FROM v2.plan_versions
    WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, [...keys, path.planId]);
  const plan = PlanVersionSchema.safeParse(row?.body).data;
  const approval = await latestPlanDecision(sql, path);
  requireReissue(plan?.revision === 2 && samePlan(plan.path, path) && plan.scopeEpoch === ownerEpoch
    && row?.digest === claims.planDigest && row.canonical_bytes === planBytes(plan) && sha256(row.canonical_bytes) === claims.planDigest
    && approval?.decision === 'approve' && samePlan(approval.path, path) && sameSubject(approval.owner, owner)
    && approval.approvalId === claims.approvalId && approval.planRevision === plan.revision && approval.scopeEpoch === ownerEpoch
    && approval.planDigest === claims.planDigest && approval.effectiveConfigDigest === plan.effectiveConfigDigest
    && approval.grantSnapshotDigest === plan.grantSnapshotDigest && Date.parse(approval.decidedAt) <= approvalCutoff.getTime(),
  'caller_reissue_plan_approval');
}

async function readPredecessor(sql: Sql, claims: CallerGrantReissueClaims, operation: CallerGrantOperation,
  policyVersion: string, policyDigest: string, issuedBy: Date, expected?: CallerGrant, allowLegacyPolicyNull = !expected) {
  const [scope, goalId] = goalKey(claims.path);
  const ref = operation === 'goal.create'
    ? ('goal.create' in claims.predecessors ? claims.predecessors['goal.create'] : undefined)
    : claims.predecessors[operation];
  requireReissue(ref, 'caller_reissue_predecessor');
  const expiryCutoff = 'mode' in claims ? new Date(claims.issuedAt) : null;
  const { grantId, revision, revokeEpoch } = ref;
  const { owner } = claims;
  const { action, purpose } = callerGrantOperations[operation];
  const { rows: [row] } = await sql.query(`SELECT g.body, g.issued_at, g.expires_at FROM v2.grants g
    JOIN v2.grant_epochs e USING (scope_id,grant_id,revision,revoke_epoch,policy_version)
    WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)=($1,$2,$3,$4,$5)
      AND (g.grantor_scope,g.grantor_actor,g.grantor_principal)=($1,$6,$7)
      AND (g.grantee_scope,g.grantee_actor,g.grantee_principal)=($1,$6,$7)
      AND (g.resource_kind,g.resource_id,g.action,g.purpose)=('goal',$8,$9,$10)
      AND g.parent_id IS NULL AND NOT g.delegation_allowed AND NOT g.export_allowed
      AND (g.issued_policy_digest=$11 OR ($13::boolean AND g.issued_policy_digest IS NULL))
      AND g.issued_at<=$12 AND g.expires_at<=clock_timestamp()
      AND ($14::timestamptz IS NULL OR g.expires_at<=$14)
      AND NOT v2.caller_grant_reissue_revoked(g.scope_id,g.grant_id)
    FOR SHARE OF e`, [scope, grantId, revision, revokeEpoch, policyVersion, owner.actorId, owner.principalId,
    goalId, action, purpose, policyDigest, issuedBy, allowLegacyPolicyNull, expiryCutoff]);
  const grant = GrantSchema.safeParse(row?.body).data;
  requireReissue(grant?.kind === 'direct' && matchesCallerGrant(grant, claims, operation)
    && grant.policyVersion === policyVersion && canonicalDigest(callerGrantRef(grant)) === canonicalDigest(ref)
    && Date.parse(grant.issuedAt) === z.date().parse(row?.issued_at).getTime()
    && Date.parse(grant.expiresAt) === z.date().parse(row?.expires_at).getTime()
    && (!expected || canonicalDigest(grant) === canonicalDigest(expected)), 'caller_reissue_predecessor');
  return grant;
}

// Same-deployment authority survives deployment history only when every transition of the environment committed
// strictly before the source approval and the proof's three predecessor grants, and the latest one ends at the
// current policy. All four source timestamps must exist; the comparison stays in PostgreSQL timestamptz.
async function sameDeploymentHistoryPrecedesSource(sql: Sql, claims: Extract<CallerGrantReissueClaims, { mode: unknown }>,
  policyVersion: string, currentPolicyDigest: string) {
  const [scope, goalId] = goalKey(claims.path);
  const refs = (['goal.create', 'goal.control.owner', 'goal.read'] as const).map(operation => claims.predecessors[operation]);
  const { rows: [row] } = await sql.query(`WITH source AS (
      SELECT (SELECT (a.body->>'decidedAt')::timestamptz FROM v2.approvals a
          WHERE (a.scope_id,a.goal_id,a.plan_id,a.approval_id,a.plan_digest)=($2,$3,$4,$5,$6)
            AND a.task_id IS NULL AND a.body->>'decision'='approve') AS approved_at,
        (SELECT g.issued_at FROM v2.grants g
          WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)=($2,$7,$8,$9,$16)) AS create_at,
        (SELECT g.issued_at FROM v2.grants g
          WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)=($2,$10,$11,$12,$16)) AS control_at,
        (SELECT g.issued_at FROM v2.grants g
          WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)=($2,$13,$14,$15,$16)) AS read_at),
    latest AS (
      SELECT t.to_policy_digest FROM v2.deployment_transition_receipts t WHERE t.environment_id=$1
      ORDER BY t.committed_at DESC,t.receipt_id DESC LIMIT 1)
    SELECT (s.approved_at IS NOT NULL AND s.create_at IS NOT NULL AND s.control_at IS NOT NULL AND s.read_at IS NOT NULL
      AND (SELECT l.to_policy_digest FROM latest l)=$17::text
      AND NOT EXISTS (SELECT 1 FROM v2.deployment_transition_receipts t WHERE t.environment_id=$1
        AND t.committed_at>=LEAST(s.approved_at,s.create_at,s.control_at,s.read_at))) AS allowed
    FROM source s`,
  [claims.environmentId, scope, goalId, claims.path.planId, claims.approvalId, claims.planDigest,
    ...refs.flatMap(ref => [ref.grantId, ref.revision, ref.revokeEpoch]), policyVersion, currentPolicyDigest]);
  return row?.allowed === true;
}

async function insertGrant(sql: Sql, scope: string, policyDigest: string, grant: CallerGrant) {
  const { capability, grantor, grantId, policyVersion, issuedAt, expiresAt } = grant;
  await sql.query(`INSERT INTO v2.grant_epochs (scope_id,grant_id,revision,revoke_epoch,policy_version)
    VALUES ($1,$2,1,0,$3)`, [scope, grantId, policyVersion]);
  await sql.query(`INSERT INTO v2.grants (scope_id,grant_id,revision,revoke_epoch,policy_version,grantor_scope,
    grantor_actor,grantor_principal,grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,
    resource_id,action,purpose,export_allowed,delegation_allowed,issued_at,expires_at,body,issued_policy_digest)
    VALUES ($1,$2,1,0,$3,$1,$4,$5,$1,$4,$5,$6,'goal',$7,$8,$9,false,false,$10,$11,$12,$13)`,
  [scope, grantId, policyVersion, grantor.actorId, grantor.principalId, capability.capabilityId, capability.resource.resourceId,
    capability.action, capability.purpose, issuedAt, expiresAt, grant, policyDigest]);
}

type CallerGrantBaseline = {
  context: TenantContext; externalId: string; policyVersion: string;
  journalHead: () => Promise<JournalHead>;
  sourceCustody?: Partial<Record<CallerGrantOperation, CallerGrant>>;
};

export async function reissueCallerGrants(pool: ConnectionPool, baseline: CallerGrantBaseline, proof: SignedCallerGrantReissue) {
  const { claims, signature } = proof;
  const { environmentId, policyDigest, owner, ownerEpoch, path, nonce, predecessors } = claims;
  const sameDeployment = 'mode' in claims;
  const transitionReceiptId = sameDeployment ? null : claims.transitionReceiptId;
  const predecessorIds = Object.values(predecessors).map(ref => ref.grantId);
  const { context } = baseline;
  requireReissue(context.channel === 'cli' && context.principal.role === 'owner'
    && sameScope(context.principal.scope, path.scope) && sameSubject(context.principal.subject, owner) && context.scopeEpoch === ownerEpoch, 'caller_reissue_owner');
  const bytes = callerGrantReissueBytes(claims);
  const proofDigest = sha256(bytes);
  const [scope, goalId] = goalKey(path);
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const { rows: [gate] } = await sql.query('SELECT * FROM v2.lock_deployment_transition_gate()');
    const head = await baseline.journalHead();
    requireReissue(gate?.is_open && !gate.pending && !gate.restore_required && gate.proof
      && Number(gate.watermark) === head.sequence && gate.head === head.hash, 'caller_reissue_recovery_gate');
    const key = await readG5OwnerKey(sql, environmentId);
    requireReissue(verify(null, bytes, key, Buffer.from(signature, 'base64url')), 'caller_reissue_signature');

    const { rows: [deployment] } = await sql.query('SELECT environment_id,policy_digest FROM v2.deployment WHERE singleton');
    requireReissue(deployment?.environment_id === environmentId && deployment.policy_digest === policyDigest, 'caller_reissue_deployment');
    // The same gate lock orders this lookup with transition receipt appends and journal revokes.
    const { rows: [transition] } = await sql.query(`SELECT receipt_id,from_policy_digest,to_policy_digest,committed_at
      FROM v2.deployment_transition_receipts WHERE environment_id=$1
      ORDER BY committed_at DESC,receipt_id DESC LIMIT 1`, [environmentId]);
    let fromPolicyDigest = policyDigest;
    let approvalCutoff = new Date(claims.issuedAt);
    if (sameDeployment) {
      requireReissue(!transition
        || await sameDeploymentHistoryPrecedesSource(sql, claims, baseline.policyVersion, z.string().parse(deployment.policy_digest)),
        'caller_reissue_transition');
      requireReissue(baseline.sourceCustody, 'caller_reissue_custody');
    } else {
      requireReissue(transition && transition.receipt_id === transitionReceiptId && transition.to_policy_digest === policyDigest,
        'caller_reissue_transition');
      fromPolicyDigest = z.string().parse(transition.from_policy_digest);
      approvalCutoff = z.date().parse(transition.committed_at);
    }

    const { rows: [membership] } = await sql.query(`SELECT 'planning'=ANY(m.purposes) AS planning FROM v2.memberships m JOIN v2.identity_bindings i
      USING (scope_id,principal_id,actor_id,epoch)
      WHERE (m.scope_id,m.principal_id,m.actor_id,m.epoch,m.role,i.channel,i.external_digest)=($1,$2,$3,$4,'owner','cli',$5)
        AND m.active AND i.active AND i.named_by IS NULL AND m.purposes @> ARRAY['execution','owner-review']::v2.id[]
        AND m.privileges @> ARRAY['command','goal_read']::text[] FOR SHARE OF m,i`,
    [scope, owner.principalId, owner.actorId, ownerEpoch, sha256(baseline.externalId)]);
    requireReissue(membership, 'caller_reissue_membership');
    const { rows: [saved] } = await sql.query(`SELECT proof_digest,body FROM v2.caller_grant_reissue_receipts
      WHERE (environment_id,nonce)=($1,$2)`, [environmentId, nonce]);
    if (saved) {
      requireReissue(saved.proof_digest === proofDigest, 'caller_reissue_nonce_conflict');
      return CallerGrantReissueReceiptSchema.parse(saved.body);
    }
    const current = NewCallerGrantReissueClaimsSchema.safeParse(claims).data;
    requireReissue(current, 'caller_reissue_legacy_replay_only');
    requireReissue(membership.planning === true, 'caller_reissue_membership');
    await bindTenantSettings(sql, context, { purpose: 'owner-review', action: 'read' }, head, { environmentId, policyDigest });
    await requireCurrentGoal(sql, claims, approvalCutoff);
    const { rowCount } = await sql.query(`SELECT 1 FROM v2.caller_grant_reissue_receipts
      WHERE scope_id=$1 AND (predecessor_create=ANY($2::text[]) OR predecessor_control=ANY($2::text[])
        OR predecessor_read=ANY($2::text[]))`, [scope, predecessorIds]);
    requireReissue(rowCount === 0, 'caller_reissue_predecessor_spent');

    const { policyVersion } = baseline;
    const readFrom = (operation: CallerGrantOperation, source = claims) =>
      readPredecessor(sql, source, operation, policyVersion, fromPolicyDigest, approvalCutoff);
    const legacyOperations = ['goal.control.owner', 'goal.read'] as const;
    let prior: CallerGrantReissueReceipt | undefined;
    if (current.priorReceiptDigest) {
      const create = current.predecessors['goal.create'];
      const { rows: [row] } = await sql.query(`SELECT body,proof_digest FROM v2.caller_grant_reissue_receipts
        WHERE (environment_id,scope_id,goal_id)=($1,$2,$3) AND transition_receipt_id IS NOT DISTINCT FROM $4::v2.digest
          AND (predecessor_create IS NULL OR body->'successors'->'goal.create'->>'grantId'=$7)
          AND body->'successors'->'goal.control.owner'->>'grantId'=$5
          AND body->'successors'->'goal.read'->>'grantId'=$6`,
      [environmentId, scope, goalId, transitionReceiptId, predecessors['goal.control.owner'].grantId, predecessors['goal.read'].grantId,
        create.grantId]);
      prior = CallerGrantReissueReceiptSchema.safeParse(row?.body).data;
      requireReissue(prior && row?.proof_digest === prior.proofDigest && matchesPriorCallerReceipt(prior, current, fromPolicyDigest),
        'caller_reissue_prior_receipt');
      if (!isCurrentCallerGrantReissueReceipt(prior)) {
        const { rows: [original] } = await sql.query('SELECT v2.caller_grant_reissue_original_create($1,$2,$3,$4,$5) AS matches',
          [scope, goalId, create.grantId, create.revision, create.revokeEpoch]);
        requireReissue(original?.matches === true, 'caller_reissue_predecessor');
        for (const operation of legacyOperations) await readFrom(operation, prior.claims);
      }
    } else {
      // A policy transition does not turn a reissued grant into an original grant.
      const { rowCount: successorCount } = await sql.query(`SELECT 1 FROM v2.caller_grant_reissue_receipts r
        CROSS JOIN LATERAL jsonb_each(r.body->'successors') AS successor(operation, ref)
        WHERE r.environment_id=$1 AND r.scope_id=$2 AND successor.ref->>'grantId'=ANY($3::text[])`,
      [environmentId, scope, predecessorIds]);
      requireReissue(successorCount === 0, 'caller_reissue_prior_receipt');
    }
    const readCaller = (operation: CallerGrantOperation, expected: CallerGrant | undefined) => {
      if (sameDeployment) {
        const pinned = baseline.sourceCustody?.[operation];
        requireReissue(pinned && (!prior || (expected && canonicalDigest(pinned) === canonicalDigest(expected))), 'caller_reissue_custody');
        return readPredecessor(sql, claims, operation, policyVersion, policyDigest, approvalCutoff, pinned, !prior);
      }
      return prior && expected
        ? readPredecessor(sql, claims, operation, policyVersion, policyDigest, new Date(prior.committedAt), expected)
        : readFrom(operation);
    };
    const predecessorGrants = {
      'goal.create': await readCaller('goal.create', prior && isCurrentCallerGrantReissueReceipt(prior) ? prior.grants['goal.create'] : undefined),
      'goal.control.owner': await readCaller('goal.control.owner', prior?.grants['goal.control.owner']),
      'goal.read': await readCaller('goal.read', prior?.grants['goal.read']),
    };
    const issuedAt = await databaseTime(sql);
    requireReissue(Date.parse(claims.issuedAt) >= approvalCutoff.getTime() && Date.parse(claims.issuedAt) <= Date.parse(issuedAt)
      && Date.parse(issuedAt) < Date.parse(claims.expiresAt), 'caller_reissue_expired');
    const successor = (operation: CallerGrantOperation): CallerGrant => ({
      ...predecessorGrants[operation], grantId: callerGrantSuccessorId(proofDigest, operation),
      revision: 1, revokeEpoch: 0, issuedAt, expiresAt: claims.expiresAt,
    });
    const grants = {
      'goal.create': successor('goal.create'), 'goal.control.owner': successor('goal.control.owner'), 'goal.read': successor('goal.read'),
    };
    for (const grant of Object.values(grants)) await insertGrant(sql, scope, policyDigest, grant);
    const successors = {
      'goal.create': callerGrantRef(grants['goal.create']), 'goal.control.owner': callerGrantRef(grants['goal.control.owner']),
      'goal.read': callerGrantRef(grants['goal.read']),
    };
    const receipt = NewCallerGrantReissueReceiptSchema.parse({
      version: 1, ...('mode' in current && { mode: current.mode }),
      proofDigest, fromPolicyDigest, claims: current, committedAt: issuedAt, grants, successors,
    });
    await sql.query(`INSERT INTO v2.caller_grant_reissue_receipts
      (environment_id,nonce,scope_id,goal_id,transition_receipt_id,proof_digest,predecessor_control,predecessor_read,predecessor_create,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [environmentId, nonce, scope, goalId, transitionReceiptId, proofDigest, predecessors['goal.control.owner'].grantId,
      predecessors['goal.read'].grantId, current.predecessors['goal.create'].grantId, receipt]);
    return receipt;
  }));
}
