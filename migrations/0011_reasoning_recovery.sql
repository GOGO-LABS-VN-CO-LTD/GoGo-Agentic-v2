CREATE POLICY legacy_recovery_read ON v2.reasoning_legacy_content FOR SELECT TO v2_recovery
  USING (scope_id=v2.selected_scope());
GRANT SELECT ON v2.reasoning_legacy_content TO v2_recovery;

-- A lock-only definer lets the dispatcher serialize with operator UPDATEs
-- without giving the app role permission to change a window.
CREATE POLICY window_lock_read ON v2.reasoning_windows FOR SELECT TO v2_owner
  USING (v2.owned(scope_id,'dispatch'));
CREATE POLICY window_lock ON v2.reasoning_windows FOR UPDATE TO v2_owner
  USING (v2.owned(scope_id,'dispatch')) WITH CHECK (false);
CREATE FUNCTION v2.lock_g2_window(window_key text) RETURNS timestamptz
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,v2 AS $$
  SELECT ends_at FROM v2.reasoning_windows
  WHERE scope_id=v2.selected_scope() AND window_id=window_key AND v2.owned(scope_id,'dispatch')
    AND starts_at<=clock_timestamp() AND ends_at>clock_timestamp()
  FOR SHARE
$$;
REVOKE ALL ON FUNCTION v2.lock_g2_window(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_g2_window(text) TO v2_app;

ALTER TABLE v2.reasoning_turns DROP CONSTRAINT reasoning_turns_stage_check;
ALTER TABLE v2.reasoning_turns ADD CHECK (stage IN ('prepared','observed','checkpoint','retryable','readback'));
