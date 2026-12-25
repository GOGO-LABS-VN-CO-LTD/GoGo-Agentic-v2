import { z } from 'zod';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { GrantSchema } from '../src/contracts/expansion.ts';
import { digest, samePlan, sameSubject } from '../src/contracts/scope.ts';
import { reviewRevisionCurrent } from '../src/persistence/commands.ts';
import { goalResource } from '../src/persistence/ingress-policy.ts';
import { scopeKey, transaction, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, JournalHead, Sql } from '../src/persistence/postgres.ts';
import { ReviewTicket } from '../src/planning/owner-review.ts';
import { telegramIntakeRouteId } from '../src/persistence/telegram-intake.ts';
import { readPilotCustodyPlan } from '../src/entry/g5-pilot-custody.ts';
import { permitted, requirePilot } from '../src/entry/g5-pilot-dispatch-config.ts';
import { pilotPlanPath } from './g5-pilot-dispatch.ts';
import type { PilotIdentity } from './g5-pilot-dispatch.ts';
import type { PilotConfig } from './g5-pilot.ts';

async function ensureIdentity(sql: Sql, binding: unknown[], retry: boolean) {
  if (!retry) {
    await sql.query(`INSERT INTO v2.identity_bindings
      (scope_id,principal_id,actor_id,channel,external_digest,epoch,active)
      VALUES ($1,$2,$3,$4,$5,$6,true) ON CONFLICT DO NOTHING`, binding);
  }
  const match = await sql.query(`SELECT 1 FROM v2.identity_bindings
    WHERE (scope_id,principal_id,actor_id,channel,external_digest,epoch)=($1,$2,$3,$4,$5,$6)
      AND active AND named_by IS NULL`, binding);
  requirePilot(match.rowCount === 1, 'telegram_identity_mismatch');
}

export async function bindPilotTelegram(config: PilotConfig, journalHead: JournalHead, owner: PilotIdentity,
  args: string[], provision: () => Promise<ConnectionPool>) {
  const settings = config.dispatch;
  const route = settings?.telegram;
  requirePilot(settings && route, 'telegram_custody');
  requirePilot(['goal.read', 'telegram.command.goal-status', 'telegram.command.goal-question'].every(operation =>
    config.rolePolicy.operations.some(row => row.operationId === operation && row.channels.includes('gogo_telegram')
      && row.roles.includes('owner') && row.resourceKinds.includes('goal') && row.purposes.includes('owner-review'))),
  'telegram_policy');
  const [goalId, rawReviewId, rawDigest] = args;
  const path = pilotPlanPath(config, settings.runId);
  requirePilot(goalId === path.goalId, 'pilot_goal');
  const reviewId = z.uuid().parse(rawReviewId);
  const planDigest = digest.parse(rawDigest);
  const { environmentId, policyDigest } = config;
  const { tenantRoot, worktreeRoot, createdAt, grantExpiresAt } = settings;
  const { telegram } = await permitted('telegram_custody', () =>
    readPilotCustodyPlan({ environmentId, policyDigest, plan: path, tenantRoot, worktreeRoot }, 'telegram_custody'));
  requirePilot(telegram && canonicalDigest(telegram) === canonicalDigest({ ...route, createdAt, grantExpiresAt }),
    'telegram_custody');
  const { botId, chatId, topicId, ownerUserId } = telegram;
  const scope = scopeKey(path.scope);
  const { context } = owner;
  const { actorId, principalId } = context.principal.subject;
  const epoch = context.scopeEpoch;
  const pollExternalId = 'telegram-poll-' + canonicalDigest({ environmentId, scope, botId });
  const bindingId = 'g5-telegram-' + canonicalDigest({ environmentId, scope, goalId });
  const topic = [environmentId, botId, chatId, topicId];
  const pool = await provision();
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const fence = await sql.query('SELECT v2.lock_telegram_provision($1,$2) AS locked',
      [String(journalHead.sequence), journalHead.hash]);
    requirePilot(fence.rows[0]?.locked === true, 'telegram_recovery_gate');
    await owner.broker.bind(sql, context, { purpose: 'command', action: 'read' }, journalHead);

    // Every provisioner checks both directions under the same locks, in the same order.
    for (const key of [JSON.stringify([environmentId, scope, goalId]), JSON.stringify(topic)]) {
      await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 351))', [key]);
    }
    const binding = await sql.query(`SELECT binding_id,active,
        (binding_id,scope_id,goal_id,bot_id,chat_id,topic_id,review_ref,allowed_user_ids)
          = ($5,$6,$7,$2,$3,$4,$8,ARRAY[$9]::text[]) AS exact
      FROM v2.telegram_bindings WHERE environment_id=$1
        AND (binding_id=$5 OR (scope_id,goal_id)=($6,$7) OR (bot_id,chat_id,topic_id)=($2,$3,$4))
      FOR UPDATE`, [...topic, bindingId, scope, goalId, reviewId, ownerUserId]);
    const retry = binding.rows.length > 0;
    requirePilot(!retry || (binding.rows.length === 1 && binding.rows[0]?.active && binding.rows[0]?.exact),
      'telegram_binding_conflict');

    const member = await sql.query(`SELECT 1 FROM v2.memberships m JOIN v2.identity_bindings b
      USING (scope_id,principal_id,actor_id,epoch) CROSS JOIN v2.deployment d
      WHERE (m.scope_id,m.principal_id,m.actor_id,m.epoch)=($1,$2,$3,$4) AND m.role='owner'
        AND m.active AND b.channel='cli' AND b.external_digest=$5 AND b.active AND b.named_by IS NULL
        AND m.purposes @> ARRAY['command','owner-review']::v2.id[]
        AND m.privileges @> ARRAY['command','goal_read']
        AND (d.environment_id,d.policy_digest)=($6,$7)`,
    [scope, principalId, actorId, epoch, sha256(config.identities.owner.externalId), environmentId, policyDigest]);
    requirePilot(member.rowCount === 1, 'telegram_owner_membership');

    const current = (await sql.query(`SELECT h.revision::text,h.scope_epoch::text
      FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id) JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
      WHERE (h.scope_id,h.goal_id,h.plan_id,p.digest)=($1,$2,$3,$4)
        AND (g.owner_actor,g.owner_id)=($5,$6) FOR NO KEY UPDATE OF h`,
    [scope, goalId, path.planId, planDigest, actorId, principalId])).rows[0];
    requirePilot(current, 'telegram_goal_plan_owner');
    const review = (await sql.query(`SELECT r.body FROM v2.owner_reviews r
      LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
      JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(r.scope_id,r.goal_id,r.sequence)
      JOIN v2.policy_decisions d ON (d.scope_id,d.goal_id,d.command_id)=(o.scope_id,o.goal_id,o.command_id)
      WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3) AND s.review_id IS NULL AND r.source_sequence IS NULL
        AND (d.environment_id,d.actor_id,d.principal_id,d.session_id)=($4,$5,$6,$7)
        AND d.binding_kind='command' AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()`,
    [scope, goalId, reviewId, environmentId, actorId, principalId, context.sessionId])).rows[0];
    const ticket = ReviewTicket.safeParse(review?.body).data;
    requirePilot(ticket?.reviewId === reviewId && ticket.telegram === null && ticket.sessionId === context.sessionId
      && sameSubject(ticket.owner, context.principal.subject) && ticket.membershipEpoch === epoch
      && String(ticket.scopeEpoch) === current.scope_epoch && ticket.plan?.taskId === null
      && samePlan(ticket.plan.path, path) && ticket.plan.digest === planDigest && ticket.plan.confirmationDigest === planDigest
      && await reviewRevisionCurrent(sql, path, ticket.commandRevision, Number(current.revision)), 'telegram_review_stale');

    if (!retry) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'service',$3,ARRAY['telegram-poll']::v2.id[],ARRAY['telegram_poll'])
        ON CONFLICT DO NOTHING`, [scope, pollExternalId, epoch]);
    }
    const operator = await sql.query(`SELECT 1 FROM v2.memberships
      WHERE (scope_id,principal_id,actor_id,role,epoch)=($1,$2,$2,'service',$3)
        AND active AND purposes=ARRAY['telegram-poll']::v2.id[] AND privileges=ARRAY['telegram_poll']`,
    [scope, pollExternalId, epoch]);
    requirePilot(operator.rowCount === 1, 'telegram_operator_mismatch');
    await ensureIdentity(sql, [scope, pollExternalId, pollExternalId, 'worker', sha256(pollExternalId), epoch], retry);
    await ensureIdentity(sql, [scope, principalId, actorId, 'gogo_telegram', sha256(ownerUserId), epoch], retry);

    const policyVersion = config.rolePolicy.policyId;
    const grants = [];
    for (const action of ['read', 'question'] as const) {
      const grantId = canonicalDigest({ bindingId, action });
      const find = () => sql.query(`SELECT g.grant_id,g.revision::text,g.revoke_epoch::text FROM v2.grants g
        WHERE (g.scope_id,g.grantee_scope,g.grantee_actor,g.grantee_principal,g.resource_kind,g.resource_id,g.action,g.purpose,g.policy_version)
          = ($1,$1,$2,$3,'goal',$4,$5,'owner-review',$6)
          AND ($5='read' OR g.grant_id=$7)
          AND (g.grant_id<>$7 OR (g.issued_at,g.expires_at)=($8::timestamptz,$9::timestamptz))
          AND v2.live_grant($1,g.grant_id,g.revision,g.revoke_epoch,$2,$3,$1,'goal',$4,$5,'owner-review',NULL,$6)
        ORDER BY g.grant_id LIMIT 1`, [scope, actorId, principalId, goalId, action, policyVersion, grantId, createdAt, grantExpiresAt]);
      let currentGrant = (await find()).rows[0];
      if (!currentGrant && !retry) {
        const grant = GrantSchema.parse({
          version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion,
          grantor: context.principal.subject, grantee: context.principal.subject, granteeScope: path.scope,
          issuedAt: createdAt, expiresAt: grantExpiresAt, delegationAllowed: false,
          capability: { version: 1, capabilityId: grantId, purpose: 'owner-review', action,
            exportAllowed: false, resource: goalResource(path) },
        });
        await sql.query('INSERT INTO v2.grant_epochs VALUES ($1,$2,1,0,$3)', [scope, grantId, policyVersion]);
        await sql.query(`INSERT INTO v2.grants
          (scope_id,grant_id,revision,revoke_epoch,policy_version,grantor_scope,grantor_actor,grantor_principal,
            grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,resource_id,action,purpose,
            export_allowed,delegation_allowed,issued_at,expires_at,body)
          VALUES ($1,$2,1,0,$3,$1,$4,$5,$1,$4,$5,$2,'goal',$6,$7,'owner-review',false,false,$8,$9,$10)`,
        [scope, grantId, policyVersion, actorId, principalId, goalId, action, createdAt, grantExpiresAt, grant]);
        currentGrant = (await find()).rows[0];
      }
      requirePilot(currentGrant, 'telegram_grant_mismatch');
      grants.push({ action, grantId: String(currentGrant.grant_id), revision: Number(currentGrant.revision),
        revokeEpoch: Number(currentGrant.revoke_epoch) });
    }
    if (!retry) {
      await sql.query(`INSERT INTO v2.telegram_bindings
        (binding_id,environment_id,bot_id,chat_id,topic_id,scope_id,goal_id,review_ref,allowed_user_ids)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,ARRAY[$9]::text[])`, [bindingId, ...topic, scope, goalId, reviewId, ownerUserId]);
    }
    return { bindingId, path: { scope: path.scope, goalId }, reviewRef: reviewId, pollExternalId, grants };
  }));
}

// #269 A1: commission the Owner's intake route. It binds no Goal, review or grant; Goal creation (A2) resolves
// its own authority later. The route, poll operator and Owner Telegram identity come from the approved custody plan.
export async function bindPilotTelegramIntake(config: PilotConfig, journalHead: JournalHead, owner: PilotIdentity,
  provision: () => Promise<ConnectionPool>) {
  const settings = config.dispatch;
  requirePilot(settings, 'telegram_custody');
  requirePilot(config.rolePolicy.operations.some(row => row.operationId === 'goal.create' && row.channels.includes('gogo_telegram')
    && row.roles.includes('owner') && row.resourceKinds.includes('goal') && row.purposes.includes('planning')), 'telegram_policy');
  const path = pilotPlanPath(config, settings.runId);
  const { environmentId, policyDigest } = config;
  const { tenantRoot, worktreeRoot } = settings;
  const { telegramIntake } = await permitted('telegram_custody', () =>
    readPilotCustodyPlan({ environmentId, policyDigest, plan: path, tenantRoot, worktreeRoot }, 'telegram_custody'));
  requirePilot(telegramIntake, 'telegram_custody');
  const { botId, chatId, ownerUserId, repository, baseRef, allowedPaths } = telegramIntake;
  const scope = scopeKey(path.scope);
  const { context } = owner;
  const { actorId, principalId } = context.principal.subject;
  const epoch = context.scopeEpoch;
  const pollExternalId = 'telegram-poll-' + canonicalDigest({ environmentId, scope, botId });
  const routeId = telegramIntakeRouteId(environmentId, path.scope, botId, chatId);
  const route = [routeId, environmentId, botId, chatId, scope, ownerUserId, repository, baseRef, allowedPaths];
  const pool = await provision();
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const fence = await sql.query('SELECT v2.lock_telegram_provision($1,$2) AS locked',
      [String(journalHead.sequence), journalHead.hash]);
    requirePilot(fence.rows[0]?.locked === true, 'telegram_recovery_gate');
    await owner.broker.bind(sql, context, { purpose: 'command', action: 'read' }, journalHead);
    await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 269))', [JSON.stringify([environmentId, botId, chatId])]);
    const existing = await sql.query(`SELECT active,
        (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths)
          = ($1,$2,$3,$4,$5,$6,$7,$8,$9::text[]) AS exact
      FROM v2.telegram_intake_routes WHERE route_id=$1 OR (environment_id,bot_id,chat_id)=($2,$3,$4) FOR UPDATE`, route);
    const retry = existing.rows.length > 0;
    // A revoked or different route is never reactivated or edited here.
    requirePilot(!retry || (existing.rows.length === 1 && existing.rows[0]?.active && existing.rows[0]?.exact),
      'telegram_intake_conflict');

    const member = await sql.query(`SELECT 1 FROM v2.memberships m JOIN v2.identity_bindings b
      USING (scope_id,principal_id,actor_id,epoch) CROSS JOIN v2.deployment d
      WHERE (m.scope_id,m.principal_id,m.actor_id,m.epoch)=($1,$2,$3,$4) AND m.role='owner'
        AND m.active AND b.channel='cli' AND b.external_digest=$5 AND b.active AND b.named_by IS NULL
        AND m.purposes @> ARRAY['command','planning']::v2.id[]
        AND m.privileges @> ARRAY['command','goal_read']
        AND (d.environment_id,d.policy_digest)=($6,$7)`,
    [scope, principalId, actorId, epoch, sha256(config.identities.owner.externalId), environmentId, policyDigest]);
    requirePilot(member.rowCount === 1, 'telegram_owner_membership');

    if (!retry) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'service',$3,ARRAY['telegram-poll']::v2.id[],ARRAY['telegram_poll'])
        ON CONFLICT DO NOTHING`, [scope, pollExternalId, epoch]);
    }
    const operator = await sql.query(`SELECT 1 FROM v2.memberships
      WHERE (scope_id,principal_id,actor_id,role,epoch)=($1,$2,$2,'service',$3)
        AND active AND purposes=ARRAY['telegram-poll']::v2.id[] AND privileges=ARRAY['telegram_poll']`,
    [scope, pollExternalId, epoch]);
    requirePilot(operator.rowCount === 1, 'telegram_operator_mismatch');
    await ensureIdentity(sql, [scope, pollExternalId, pollExternalId, 'worker', sha256(pollExternalId), epoch], retry);
    await ensureIdentity(sql, [scope, principalId, actorId, 'gogo_telegram', sha256(ownerUserId), epoch], retry);
    if (!retry) {
      await sql.query(`INSERT INTO v2.telegram_intake_routes
        (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::text[])`, route);
    }
    return { routeId, scope: path.scope, botId, chatId, ownerUserId, repository, baseRef, allowedPaths, pollExternalId };
  }));
}
