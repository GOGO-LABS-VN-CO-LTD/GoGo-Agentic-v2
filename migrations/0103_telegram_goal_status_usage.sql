-- #353: /goal-status shows the settled usage of the bound Goal to its Owner in Telegram.
-- The app role gets no usage rows. Only this definer reads them, for one Goal, while the exact
-- Topic binding of that Goal stays active and locked in the caller's read transaction.
CREATE POLICY telegram_goal_usage_reservations ON v2.usage_reservations FOR SELECT TO v2_policy USING (
  scope_id = v2.selected_scope() AND goal_id IS NOT NULL
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('role') = 'owner'
  AND v2.setting('purpose') = 'owner-review' AND v2.setting('action') = 'read'
);
CREATE POLICY telegram_goal_usage_settlements ON v2.usage_ledger FOR SELECT TO v2_policy USING (
  scope_id = v2.selected_scope() AND kind = 'settlement'
  AND v2.setting('channel') = 'gogo_telegram' AND v2.setting('role') = 'owner'
  AND v2.setting('purpose') = 'owner-review' AND v2.setting('action') = 'read'
);

-- Returns the input and output token units of each settlement of the bound Goal, or NULL when the
-- binding is no longer the active route of that Goal for this sender. Invocation and task metadata stay behind.
CREATE FUNCTION v2.read_telegram_goal_usage(binding text, goal_scope text, goal text, received_bot text,
  received_chat text, received_topic text, sender text, ref text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  units jsonb;
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'gogo_telegram' OR v2.setting('role') IS DISTINCT FROM 'owner'
      OR v2.setting('purpose') IS DISTINCT FROM 'owner-review' OR v2.setting('action') IS DISTINCT FROM 'read'
      OR received_bot IS DISTINCT FROM v2.setting('telegram_bot')
      OR goal_scope IS DISTINCT FROM v2.selected_scope()
      OR v2.owned(goal_scope, 'goal_read') IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'telegram_binding_policy_mismatch' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM v2.telegram_bindings b
    WHERE b.environment_id = v2.setting('environment') AND b.binding_id = binding
      AND b.active AND b.scope_id = goal_scope AND b.goal_id = goal
      AND b.bot_id = received_bot AND b.chat_id = received_chat AND b.topic_id = received_topic
      AND received_chat = v2.setting('telegram_chat') AND received_topic = v2.setting('telegram_topic')
      AND sender = v2.setting('telegram_sender')
      AND EXISTS (SELECT 1 FROM v2.deployment d WHERE d.singleton
        AND (d.environment_id,d.policy_digest) = (v2.setting('environment'),v2.setting('policy')))
      AND sender = ANY(b.allowed_user_ids) AND b.review_ref IS NOT DISTINCT FROM ref
    FOR SHARE OF b;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  PERFORM 1 FROM v2.goals g
    WHERE (g.scope_id, g.goal_id) = (goal_scope, goal)
      AND g.owner_actor = v2.setting('actor') AND g.owner_id = v2.setting('principal')
      AND g.body->>'environmentId' = v2.setting('environment');
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('inputTokens', s.body #> '{units,inputTokens}',
      'outputTokens', s.body #> '{units,outputTokens}') ORDER BY r.invocation_id), '[]'::jsonb)
    INTO units
    FROM v2.usage_reservations r
    JOIN v2.usage_ledger s ON (s.scope_id, s.invocation_id, s.account_id) = (r.scope_id, r.invocation_id, r.account_id)
      AND s.kind = 'settlement'
    WHERE (r.scope_id, r.goal_id) = (goal_scope, goal);
  RETURN units;
END
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.read_telegram_goal_usage(text,text,text,text,text,text,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.read_telegram_goal_usage(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.read_telegram_goal_usage(text,text,text,text,text,text,text,text) TO v2_app;
