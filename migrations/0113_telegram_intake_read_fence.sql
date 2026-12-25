-- Preserve the existing definer owner and EXECUTE grants. NULL matches only a pre-review binding.
CREATE OR REPLACE FUNCTION v2.lock_telegram_binding_for_read(binding text, goal_scope text, goal text, received_bot text,
  received_chat text, received_topic text, sender text, ref text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'gogo_telegram' OR v2.setting('role') IS DISTINCT FROM 'owner'
      OR v2.setting('purpose') IS DISTINCT FROM 'owner-review' OR v2.setting('action') IS DISTINCT FROM 'read'
      OR received_bot IS DISTINCT FROM v2.setting('telegram_bot')
      OR v2.owned(goal_scope, 'goal_read') IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'telegram_binding_policy_mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM v2.telegram_bindings b
    WHERE b.environment_id = v2.setting('environment') AND b.binding_id = binding
      AND b.active AND b.scope_id = goal_scope AND b.goal_id = goal
      AND b.bot_id = received_bot AND b.chat_id = received_chat AND b.topic_id = received_topic
      AND goal_scope = v2.selected_scope()
      AND received_chat = v2.setting('telegram_chat') AND received_topic = v2.setting('telegram_topic')
      AND sender = v2.setting('telegram_sender')
      AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
        AND (d.environment_id,d.policy_digest) = (v2.setting('environment'),v2.setting('policy')))
      AND EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id,g.goal_id) = (b.scope_id,b.goal_id)
        AND (g.owner_actor,g.owner_id) = (v2.setting('actor'),v2.setting('principal'))
        AND g.body->>'environmentId' = b.environment_id)
      AND sender = ANY(b.allowed_user_ids) AND b.review_ref IS NOT DISTINCT FROM ref
    FOR SHARE OF b
  );
END
$$;
