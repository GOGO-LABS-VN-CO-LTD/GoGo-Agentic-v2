-- Keep the command fence separate. Catalog replies hold the exact active route
-- through the read transaction using the Owner's read privilege.
CREATE FUNCTION v2.lock_telegram_binding_for_read(binding text, goal_scope text, goal text, received_bot text,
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
      AND sender = ANY(b.allowed_user_ids) AND b.review_ref = ref
    FOR SHARE OF b
  );
END
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.lock_telegram_binding_for_read(text,text,text,text,text,text,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.lock_telegram_binding_for_read(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_telegram_binding_for_read(text,text,text,text,text,text,text,text) TO v2_app;

-- Expose only publication evidence for Goals owned by the Telegram reader.
CREATE POLICY telegram_catalog_attempt_read ON v2.delivery_attempts FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'goal_read') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review' AND v2.setting('action') = 'read'
  AND body->>'kind' = 'g5_publish'
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id) = (delivery_attempts.scope_id,delivery_attempts.goal_id)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
      AND g.body->>'environmentId' = v2.setting('environment'))
);
CREATE POLICY telegram_catalog_receipt_read ON v2.effect_receipts FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'goal_read') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review' AND v2.setting('action') = 'read'
  AND EXISTS (SELECT 1 FROM v2.delivery_attempts a
    WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id) =
      (effect_receipts.scope_id,effect_receipts.goal_id,effect_receipts.plan_id,effect_receipts.task_id,
        effect_receipts.run_id,effect_receipts.action_id,effect_receipts.attempt_id)
      AND a.body->>'kind' = 'g5_publish')
  -- Ownership is checked on the Goal itself: an attempt can also be visible through scoped_read.
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id) = (effect_receipts.scope_id,effect_receipts.goal_id)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
      AND g.body->>'environmentId' = v2.setting('environment'))
);
-- A lost acknowledgement leaves the confirmed receipt only in the adopted ledger.
CREATE POLICY telegram_catalog_adopted_read ON v2.g5_publish_adopted_receipts FOR SELECT TO v2_app USING (
  v2.owned(scope_id, 'goal_read') AND v2.setting('role') = 'owner'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('purpose') = 'owner-review' AND v2.setting('action') = 'read'
  AND EXISTS (SELECT 1 FROM v2.delivery_attempts a
    WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id) =
      (g5_publish_adopted_receipts.scope_id,g5_publish_adopted_receipts.goal_id,g5_publish_adopted_receipts.plan_id,
        g5_publish_adopted_receipts.task_id,g5_publish_adopted_receipts.run_id,g5_publish_adopted_receipts.action_id,
        g5_publish_adopted_receipts.attempt_id)
      AND a.body->>'kind' = 'g5_publish')
  -- Ownership is checked on the Goal itself: an attempt can also be visible through scoped_read.
  AND EXISTS (SELECT 1 FROM v2.goals g
    WHERE (g.scope_id,g.goal_id) = (g5_publish_adopted_receipts.scope_id,g5_publish_adopted_receipts.goal_id)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
      AND g.body->>'environmentId' = v2.setting('environment'))
);
