-- Terminal commands only need a scoped binding verdict. Route details stay private to the poller.
CREATE FUNCTION v2.has_telegram_goal_binding(target_scope text, target_goal text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF v2.owned(target_scope, 'command') IS DISTINCT FROM true THEN
    RETURN false;
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM v2.telegram_bindings b
    WHERE b.environment_id = v2.setting('environment') AND b.scope_id = target_scope
      AND b.goal_id = target_goal AND b.active
    FOR SHARE OF b
  );
END
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.has_telegram_goal_binding(text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.has_telegram_goal_binding(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.has_telegram_goal_binding(text,text) TO v2_app;

ALTER TABLE v2.outbox ADD COLUMN telegram_send_started_at timestamptz,
  ADD CHECK (telegram_send_started_at IS NULL OR delivery_channel = 'telegram-terminal');
GRANT UPDATE (telegram_send_started_at) ON v2.outbox TO v2_app;
