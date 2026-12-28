-- #376/#271/#351 A2: an accepted intake request creates exactly one Goal, bound to the Topic it arrived in.
-- The claim fixes the Goal identity before any Goal exists; later rows cannot change it.
ALTER TABLE v2.telegram_intake_topics ADD COLUMN goal_id v2.id;
ALTER TABLE v2.telegram_intake_topics ADD CONSTRAINT telegram_intake_topic_goal
  CHECK (goal_id IS NOT NULL AND goal_id ~ '^tg-[0-9a-f]{64}$') NOT VALID;
GRANT SELECT (goal_id), INSERT (goal_id) ON v2.telegram_intake_topics TO v2_app;
GRANT SELECT (scope_id,route_id,generation,update_id,goal_id,reply_state) ON v2.telegram_intake_topics TO v2_policy;
GRANT SELECT (route_id,owner_user_id) ON v2.telegram_intake_routes TO v2_policy;

-- An intake Goal is bound before its first review exists. Only intake bindings may omit the review.
ALTER TABLE v2.telegram_bindings ALTER COLUMN review_ref DROP NOT NULL;
ALTER TABLE v2.telegram_bindings ADD CONSTRAINT telegram_binding_review_ref
  CHECK (review_ref IS NOT NULL OR binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$');

-- The intake lane now serves its own intake Goals' Topics. Any other binding on the bot (another Product's,
-- or a provisioned review binding of this Product) still belongs to a lane this one cannot serve.
CREATE OR REPLACE FUNCTION v2.telegram_intake_bot_bound(target_environment text, target_bot text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.telegram_bindings b
    WHERE b.environment_id = target_environment AND b.bot_id = target_bot AND b.active
      AND NOT (b.scope_id = v2.selected_scope() AND b.binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$'))
  WHERE target_environment = v2.setting('environment') AND target_bot = v2.setting('telegram_bot')
    AND EXISTS (SELECT 1 FROM v2.telegram_intake_routes r
      WHERE r.active AND r.scope_id = v2.selected_scope()
        AND r.environment_id = target_environment AND r.bot_id = target_bot)
    AND v2.owned(v2.selected_scope(), 'telegram_poll') AND v2.setting('role') = 'service'
    AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'telegram-poll'
$$;

-- The Owner's Telegram session acting on its own accepted claim: active route of the session's bot, claim
-- for this exact Goal and Topic, and the route Owner's Telegram identity bound to the session principal.
CREATE FUNCTION v2.telegram_intake_owner_claim(goal_scope text, goal text, received_chat text, received_topic text)
RETURNS TABLE (environment_id text, bot_id text, chat_id text, topic_id text, owner_user_id text)
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT c.environment_id, c.bot_id, c.chat_id, c.topic_id, r.owner_user_id
  FROM v2.telegram_intake_topics c JOIN v2.telegram_intake_routes r USING (route_id)
  WHERE v2.setting('channel') = 'gogo_telegram' AND v2.setting('role') = 'owner'
    AND goal_scope = v2.selected_scope() AND v2.owned(goal_scope, 'command')
    AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
      AND (d.environment_id, d.policy_digest) = (v2.setting('environment'), v2.setting('policy')))
    AND (c.environment_id, c.bot_id, c.chat_id, c.topic_id, c.scope_id, c.goal_id)
      = (v2.setting('environment'), v2.setting('telegram_bot'), received_chat, received_topic, goal_scope, goal)
    AND c.reply_state IN ('pending','sending','sent')
    AND r.active AND (r.environment_id, r.bot_id, r.chat_id, r.scope_id) = (c.environment_id, c.bot_id, c.chat_id, c.scope_id)
    AND EXISTS (SELECT 1 FROM v2.identity_bindings i
      WHERE (i.scope_id, i.actor_id, i.principal_id, i.channel) = (goal_scope, v2.setting('actor'), v2.setting('principal'), 'gogo_telegram')
        AND i.external_digest = encode(sha256(convert_to(r.owner_user_id, 'UTF8')), 'hex') AND i.active AND i.named_by IS NULL)
$$;
REVOKE ALL ON FUNCTION v2.telegram_intake_owner_claim(text,text,text,text) FROM PUBLIC;

-- goal.create needs a caller grant on the exact Goal. The commissioned route is the Owner's standing
-- authority for its chat, so the Owner's own session mints one short grant for the claimed Goal only.
GRANT INSERT ON v2.grant_epochs, v2.grants TO v2_policy;
CREATE POLICY telegram_intake_create_grant_append ON v2.grants FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^g5-telegram-intake-create-[0-9a-f]{64}$' AND parent_id IS NULL
    AND (resource_kind, action, purpose, export_allowed, delegation_allowed) = ('goal', 'create', 'planning', false, false)
    AND (grantor_scope, grantor_actor, grantor_principal) = (grantee_scope, grantee_actor, grantee_principal)
    AND (grantee_scope, grantee_actor, grantee_principal) = (scope_id, v2.setting('actor'), v2.setting('principal'))
    AND expires_at <= issued_at + interval '15 minutes' AND issued_policy_digest = v2.setting('policy')
    AND EXISTS (SELECT 1 FROM v2.telegram_intake_topics c WHERE (c.scope_id, c.goal_id) = (grants.scope_id, grants.resource_id)));
CREATE POLICY telegram_intake_create_epoch_append ON v2.grant_epochs FOR INSERT TO v2_policy
  WITH CHECK (grant_id ~ '^g5-telegram-intake-create-[0-9a-f]{64}$' AND revision = 1 AND revoke_epoch = 0
    AND scope_id = v2.selected_scope() AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('role') = 'owner');

GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.telegram_intake_owner_claim(text,text,text,text) OWNER TO v2_policy;
CREATE FUNCTION v2.telegram_intake_create_grant(goal_scope_body jsonb, goal text, received_chat text, received_topic text,
  policy_id text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  goal_scope text := v2.json_scope(goal_scope_body);
  grant_key v2.id := 'g5-telegram-intake-create-' || encode(sha256(convert_to(goal_scope || chr(10) || goal, 'UTF8')), 'hex');
  at_time timestamptz := date_trunc('milliseconds', clock_timestamp());
  owner_subject jsonb := jsonb_build_object('actorId', v2.setting('actor'), 'principalId', v2.setting('principal'));
BEGIN
  IF goal_scope IS NULL OR policy_id IS NULL OR NOT EXISTS (
      SELECT 1 FROM v2.telegram_intake_owner_claim(goal_scope, goal, received_chat, received_topic)) THEN
    RETURN NULL;
  END IF;
  -- A retry reuses the one grant for this Goal, live or not; the gate judges its lifetime.
  IF EXISTS (SELECT 1 FROM v2.grant_epochs e WHERE (e.scope_id, e.grant_id) = (goal_scope, grant_key)) THEN
    RETURN jsonb_build_object('grantId', grant_key, 'revision', 1, 'revokeEpoch', 0);
  END IF;
  PERFORM v2.store_policy_grant(v2.policy_grant_row(jsonb_build_object(
    'version', 1, 'kind', 'direct', 'grantId', grant_key, 'revision', 1, 'revokeEpoch', 0, 'policyVersion', policy_id,
    'grantor', owner_subject, 'grantee', owner_subject, 'granteeScope', goal_scope_body, 'delegationAllowed', false,
    'issuedAt', to_char(at_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expiresAt', to_char((at_time + interval '15 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'capability', jsonb_build_object('version', 1, 'capabilityId', grant_key, 'purpose', 'planning', 'action', 'create',
      'exportAllowed', false, 'resource', jsonb_build_object('scope', goal_scope_body, 'kind', 'goal', 'resourceId', goal)))));
  RETURN jsonb_build_object('grantId', grant_key, 'revision', 1, 'revokeEpoch', 0);
END $$;
ALTER FUNCTION v2.telegram_intake_create_grant(jsonb,text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_intake_create_grant(jsonb,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_create_grant(jsonb,text,text,text,text) TO v2_app;

-- The Goal's own create transaction binds its Topic. Lock order matches every binding provisioner:
-- the Goal key, then the Topic key (advisory 351), then the per-bot intake fence in the insert trigger.
GRANT INSERT ON v2.telegram_bindings TO v2_policy;
CREATE POLICY telegram_intake_binding_insert ON v2.telegram_bindings FOR INSERT TO v2_policy
  WITH CHECK (binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$' AND review_ref IS NULL AND active
    AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('role') = 'owner' AND v2.owned(scope_id, 'command'));
CREATE FUNCTION v2.bind_telegram_intake_goal(goal_scope text, goal text, received_chat text, received_topic text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  claim record;
  binding_key v2.id := 'g5-telegram-intake-goal-' || encode(sha256(convert_to(goal_scope || chr(10) || goal, 'UTF8')), 'hex');
  existing record;
  own boolean := false;
  others integer := 0;
BEGIN
  SELECT * INTO claim FROM v2.telegram_intake_owner_claim(goal_scope, goal, received_chat, received_topic);
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (goal_scope, goal)
      AND (g.owner_actor, g.owner_id) = (v2.setting('actor'), v2.setting('principal'))
      AND g.body->>'environmentId' = claim.environment_id) THEN
    RAISE EXCEPTION 'telegram_intake_binding_denied' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(
    '[' || to_json(claim.environment_id)::text || ',' || to_json(goal_scope)::text || ',' || to_json(goal)::text || ']', 351));
  PERFORM pg_advisory_xact_lock(hashtextextended('[' || to_json(claim.environment_id)::text || ',' || to_json(claim.bot_id)::text
    || ',' || to_json(claim.chat_id)::text || ',' || to_json(claim.topic_id)::text || ']', 351));
  FOR existing IN SELECT b.binding_id, b.active,
      (b.scope_id, b.goal_id, b.bot_id, b.chat_id, b.topic_id, b.allowed_user_ids)
        = (goal_scope, goal, claim.bot_id, claim.chat_id, claim.topic_id, ARRAY[claim.owner_user_id]) AS exact
    FROM v2.telegram_bindings b WHERE b.environment_id = claim.environment_id
      AND (b.binding_id = binding_key OR (b.scope_id, b.goal_id) = (goal_scope, goal)
        OR (b.bot_id, b.chat_id, b.topic_id) = (claim.bot_id, claim.chat_id, claim.topic_id))
    FOR UPDATE OF b
  LOOP
    IF existing.binding_id = binding_key AND existing.active AND existing.exact THEN own := true;
    ELSE others := others + 1;
    END IF;
  END LOOP;
  -- Any history at this Topic or Goal, revoked bindings included, is never rebound here. Only the
  -- replay of this exact create finds its own active binding and nothing else.
  IF others > 0 THEN RAISE EXCEPTION 'telegram_binding_conflict' USING ERRCODE = '23505'; END IF;
  IF own THEN RETURN binding_key; END IF;
  INSERT INTO v2.telegram_bindings (binding_id, environment_id, bot_id, chat_id, topic_id, scope_id, goal_id, review_ref, allowed_user_ids)
    VALUES (binding_key, claim.environment_id, claim.bot_id, claim.chat_id, claim.topic_id, goal_scope, goal, NULL,
      ARRAY[claim.owner_user_id]);
  RETURN binding_key;
END $$;
ALTER FUNCTION v2.bind_telegram_intake_goal(text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.bind_telegram_intake_goal(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.bind_telegram_intake_goal(text,text,text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

-- Fence both addresses when a provisioner moves an active binding. A revoke may change bot_id
-- in the same UPDATE, so locking only NEW.bot_id would let the old bot send a stale ACK.
CREATE OR REPLACE FUNCTION v2.telegram_intake_binding_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.active AND OLD.bot_id <> NEW.bot_id THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || least(OLD.bot_id, NEW.bot_id), 0));
    PERFORM pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || greatest(OLD.bot_id, NEW.bot_id), 0));
  ELSE
    PERFORM pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || NEW.bot_id, 0));
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER telegram_intake_binding_revoke_fence BEFORE UPDATE ON v2.telegram_bindings
  FOR EACH ROW WHEN (OLD.active AND NOT NEW.active) EXECUTE FUNCTION v2.telegram_intake_binding_fence();

-- A terminal refusal and its first outbox state commit with the rejected update.
ALTER TABLE v2.telegram_intake_topics
  ADD COLUMN close_result text CHECK (close_result IN ('closed','already_closed','bad_request','forbidden','insufficient_rights','unconfirmed')),
  DROP CONSTRAINT telegram_intake_topics_reply_state_check,
  ADD CHECK (reply_state IN ('pending','sending','sent','close_pending','closing','refusal_reply_pending',
    'refusal_reply_sending','refusal_reply_sent','refusal_reply_unconfirmed','refusal_reply_failed','refusal_suppressed'));
GRANT SELECT (close_result), UPDATE (close_result) ON v2.telegram_intake_topics TO v2_app;
ALTER POLICY telegram_intake_topic_delivery ON v2.telegram_intake_topics
  USING (environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
    AND reply_state IN ('pending','sending','close_pending','closing','refusal_reply_pending','refusal_reply_sending'))
  WITH CHECK (environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
    AND reply_state IN ('sending','sent','close_pending','closing','refusal_reply_pending','refusal_reply_sending',
      'refusal_reply_sent','refusal_reply_unconfirmed','refusal_reply_failed','refusal_suppressed'));
CREATE INDEX telegram_intake_refusal_pending ON v2.telegram_intake_topics (environment_id,route_id)
  WHERE reply_state IN ('close_pending','closing','refusal_reply_pending','refusal_reply_sending');

-- Look beyond the poll operator's RLS view: a revoked binding or another Product's
-- binding still identifies a Goal Topic. A claim's reserved Goal id alone does not.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.telegram_intake_can_close(target_route text, target_topic text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT NOT EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id) = (c.scope_id,c.goal_id))
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_bindings b WHERE (b.environment_id,b.bot_id,b.chat_id,b.topic_id)
      = (c.environment_id,c.bot_id,c.chat_id,c.topic_id))
  FROM v2.telegram_intake_topics c JOIN v2.telegram_intake_routes r USING (route_id)
  WHERE (c.environment_id,c.bot_id,c.scope_id,c.route_id,c.topic_id)
    = (v2.setting('environment'),v2.setting('telegram_bot'),v2.selected_scope(),target_route,target_topic)
    AND r.active AND (r.environment_id,r.bot_id,r.chat_id,r.scope_id) = (c.environment_id,c.bot_id,c.chat_id,c.scope_id)
    AND v2.setting('role') = 'service' AND v2.setting('channel') = 'worker'
    AND v2.setting('purpose') = 'telegram-poll' AND v2.owned(c.scope_id,'telegram_poll')
$$;
ALTER FUNCTION v2.telegram_intake_can_close(text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.telegram_intake_can_close(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_intake_can_close(text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;

-- No UPDATE may reopen a terminal outbox row or move it to the other kind of reply.
CREATE FUNCTION v2.telegram_intake_delivery_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF NOT (CASE OLD.reply_state
    WHEN 'pending' THEN NEW.reply_state IN ('sending','close_pending')
    WHEN 'sending' THEN NEW.reply_state = 'sent'
    WHEN 'close_pending' THEN NEW.reply_state IN ('closing','refusal_suppressed')
    WHEN 'closing' THEN NEW.reply_state IN ('refusal_reply_pending','refusal_suppressed')
    WHEN 'refusal_reply_pending' THEN NEW.reply_state IN ('refusal_reply_sending','refusal_suppressed')
    WHEN 'refusal_reply_sending' THEN NEW.reply_state IN
      ('refusal_reply_sent','refusal_reply_failed','refusal_reply_unconfirmed','refusal_suppressed')
    ELSE false END)
    OR (CASE WHEN OLD.reply_state='closing' AND NEW.reply_state='refusal_reply_pending' THEN NEW.close_result IS NULL
      ELSE NEW.close_result IS DISTINCT FROM OLD.close_result END) THEN
    RAISE EXCEPTION 'telegram_intake_delivery_transition' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER telegram_intake_delivery_transition BEFORE UPDATE OF reply_state,close_result ON v2.telegram_intake_topics
  FOR EACH ROW EXECUTE FUNCTION v2.telegram_intake_delivery_transition();
