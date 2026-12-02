ALTER TABLE v2.memberships DROP CONSTRAINT memberships_privileges_check;
ALTER TABLE v2.memberships ADD CONSTRAINT memberships_privileges_check
  CHECK (privileges <@ ARRAY['read','export','brain_write','goal_read','command','jobs','dispatch','finance','telegram_poll']);

CREATE TABLE v2.telegram_bindings (
  binding_id v2.id PRIMARY KEY,
  environment_id v2.id NOT NULL,
  bot_id text NOT NULL CHECK (bot_id ~ '^[1-9][0-9]{0,19}$'),
  chat_id text NOT NULL CHECK (chat_id ~ '^-?[1-9][0-9]{0,19}$'),
  topic_id text NOT NULL CHECK (topic_id ~ '^[1-9][0-9]{0,19}$'),
  scope_id text NOT NULL REFERENCES v2.scopes,
  goal_id v2.id NOT NULL,
  review_ref text NOT NULL CHECK (review_ref ~ '^[^[:space:]]{1,128}$'),
  allowed_user_ids text[] NOT NULL CHECK (array_ndims(allowed_user_ids) = 1
    AND array_position(allowed_user_ids, NULL) IS NULL
    AND array_to_string(allowed_user_ids, ',') ~ '^[1-9][0-9]{0,19}(,[1-9][0-9]{0,19})*$'),
  active boolean NOT NULL DEFAULT true
);
CREATE UNIQUE INDEX telegram_active_topic ON v2.telegram_bindings (environment_id,bot_id,chat_id,topic_id) WHERE active;

ALTER TABLE v2.telegram_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.telegram_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_binding_provision ON v2.telegram_bindings TO v2_provision USING (true);
GRANT SELECT, INSERT, UPDATE ON v2.telegram_bindings TO v2_provision;

CREATE FUNCTION v2.telegram_poll_operator(row_scope text, row_bot text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.owned(row_scope, 'telegram_poll') AND v2.setting('role') = 'service'
    AND v2.setting('channel') = 'worker' AND v2.setting('purpose') = 'telegram-poll'
    AND row_bot = v2.setting('telegram_bot')
$$;
REVOKE ALL ON FUNCTION v2.telegram_poll_operator(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_poll_operator(text,text) TO v2_app, v2_owner;

CREATE POLICY telegram_binding_read ON v2.telegram_bindings FOR SELECT TO v2_app USING (
  active AND environment_id = v2.setting('environment') AND v2.telegram_poll_operator(scope_id, bot_id)
);
GRANT SELECT (binding_id,environment_id,bot_id,chat_id,topic_id,scope_id,goal_id,review_ref,allowed_user_ids,active)
  ON v2.telegram_bindings TO v2_app;

CREATE POLICY telegram_poll_operator ON v2.telegram_polls TO v2_app USING (v2.telegram_poll_operator(scope_id, bot_id));
-- The existing definer finishes an open request only with the matching nonce and cursor.
CREATE POLICY telegram_poll_finish_operator_read ON v2.telegram_polls FOR SELECT TO v2_owner
  USING (v2.telegram_poll_operator(scope_id, bot_id));
CREATE POLICY telegram_poll_finish_operator_write ON v2.telegram_polls FOR UPDATE TO v2_owner
  USING (state = 'open' AND v2.telegram_poll_operator(scope_id, bot_id))
  WITH CHECK (state IN ('ready','conflict') AND v2.telegram_poll_operator(scope_id, bot_id));
CREATE POLICY telegram_update_operator_read ON v2.telegram_updates FOR SELECT TO v2_app USING (
  v2.telegram_poll_operator(scope_id, bot_id)
);
CREATE POLICY telegram_update_operator_ignore ON v2.telegram_updates FOR INSERT TO v2_app WITH CHECK (
  disposition IN ('bot_origin','rejected','reply') AND v2.telegram_poll_operator(scope_id, bot_id)
);

-- Lock the exact route until the receipt, event and cursor commit together. A rebind updates
-- the same row (or retires it before inserting the replacement), so it conflicts with FOR SHARE.
CREATE POLICY telegram_binding_fence_read ON v2.telegram_bindings FOR SELECT TO v2_policy USING (true);
CREATE POLICY telegram_binding_fence_lock ON v2.telegram_bindings FOR UPDATE TO v2_policy USING (true) WITH CHECK (false);
GRANT SELECT, UPDATE (active) ON v2.telegram_bindings TO v2_policy;

CREATE FUNCTION v2.lock_telegram_binding(binding text, goal_scope text, goal text, received_bot text,
  received_chat text, received_topic text, sender text, ref text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF v2.setting('channel') IS DISTINCT FROM 'gogo_telegram' OR v2.setting('role') IS DISTINCT FROM 'owner'
      OR received_bot IS DISTINCT FROM v2.setting('telegram_bot') OR NOT v2.owned(goal_scope, 'command')
      OR NOT EXISTS (SELECT 1 FROM v2.deployment d WHERE d.environment_id = v2.setting('environment')
        AND d.policy_digest = v2.setting('policy')) THEN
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
ALTER FUNCTION v2.lock_telegram_binding(text,text,text,text,text,text,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.lock_telegram_binding(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_telegram_binding(text,text,text,text,text,text,text,text) TO v2_app;
