CREATE FUNCTION v2.freeze_telegram_transition_baseline() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  IF session_user <> 'g5_provision' THEN
    RAISE EXCEPTION 'telegram_checkpoint_login' USING ERRCODE = '42501';
  END IF;
  LOCK TABLE v2.goals, v2.goal_heads, v2.leases, v2.telegram_polls, v2.telegram_bindings,
    v2.policy_decisions IN SHARE MODE NOWAIT;
END $$;
REVOKE ALL ON FUNCTION v2.freeze_telegram_transition_baseline() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.freeze_telegram_transition_baseline() TO v2_provision;

-- Expose only a scoped count and the deployment drain verdict to the cutover login.
CREATE POLICY telegram_checkpoint_policy_read ON v2.policy_decisions FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');
CREATE POLICY telegram_checkpoint_lease_read ON v2.leases FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');
CREATE POLICY telegram_checkpoint_poll_read ON v2.telegram_polls FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');
CREATE POLICY telegram_checkpoint_goal_read ON v2.goals FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');
CREATE POLICY telegram_checkpoint_head_read ON v2.goal_heads FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');
CREATE POLICY telegram_checkpoint_binding_read ON v2.telegram_bindings FOR SELECT TO v2_owner
  USING (session_user = 'g5_provision');

CREATE FUNCTION v2.telegram_transition_checkpoint(target_environment text, target_scope text)
RETURNS TABLE (drained boolean, receipt_count text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT NOT EXISTS (
    SELECT 1 FROM v2.goals g LEFT JOIN v2.goal_heads h USING (scope_id,goal_id)
    -- A caught-up terminal projection confirms completion even on heads that retain the ingress flag.
    WHERE h.workflow_phase IS NULL OR h.workflow_phase NOT IN ('completed','cancelled','abandoned')
      OR h.workflow_fenced OR h.recovery_readback IS NOT NULL OR h.workflow_needs_reconciliation
      OR h.sequence IS DISTINCT FROM h.workflow_sequence
  ) AND NOT EXISTS (SELECT 1 FROM v2.leases WHERE state <> 'released')
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_polls WHERE state <> 'ready')
    AND NOT EXISTS (SELECT 1 FROM v2.telegram_bindings WHERE environment_id = target_environment AND active),
    (SELECT count(*)::text FROM v2.policy_decisions WHERE scope_id = target_scope)
  WHERE session_user = 'g5_provision'
$$;
REVOKE ALL ON FUNCTION v2.telegram_transition_checkpoint(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.telegram_transition_checkpoint(text,text) TO v2_provision;
GRANT SELECT (ordinal, name, digest) ON public.v2_migration_history TO v2_provision;

CREATE POLICY telegram_checkpoint_doctor_deployment ON v2.deployment FOR SELECT
  USING (current_user = 'g5_doctor' AND session_user = 'g5_doctor');
CREATE POLICY telegram_checkpoint_doctor_receipt ON v2.deployment_transition_receipts FOR SELECT
  USING (current_user = 'g5_doctor' AND session_user = 'g5_doctor');
