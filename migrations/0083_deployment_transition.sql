CREATE TABLE v2.deployment_transition_receipts (
  environment_id v2.id NOT NULL,
  nonce v2.id NOT NULL,
  receipt_id v2.digest NOT NULL UNIQUE,
  from_policy_digest v2.digest NOT NULL,
  to_policy_digest v2.digest NOT NULL,
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (environment_id, nonce),
  CHECK (from_policy_digest <> to_policy_digest)
);
ALTER TABLE v2.deployment_transition_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.deployment_transition_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY deployment_transition_read ON v2.deployment_transition_receipts FOR SELECT TO v2_provision
  USING (session_user = 'g5_provision');
CREATE POLICY deployment_transition_append ON v2.deployment_transition_receipts FOR INSERT TO v2_provision
  WITH CHECK (session_user = 'g5_provision');
GRANT SELECT, INSERT ON v2.deployment_transition_receipts TO v2_provision;

GRANT SELECT (workflow_lineage, workflow_phase, workflow_terminal_pending, workflow_fenced, recovery_readback,
  recovery_generation, scope_epoch, admission_open, sequence, workflow_sequence, workflow_needs_reconciliation, intake_digest) ON v2.goal_heads TO v2_provision;
GRANT SELECT (canonical_bytes) ON v2.plan_versions TO v2_provision;
GRANT SELECT (scope_id, goal_id, body) ON v2.inbox TO v2_provision;
CREATE POLICY deployment_transition_create_read ON v2.inbox FOR SELECT TO v2_provision
  USING (session_user = 'g5_provision' AND body->>'sequence' = '1' AND body->>'kind' = 'goal_phase');

CREATE FUNCTION v2.lock_deployment_transition_gate()
RETURNS TABLE (is_open boolean, watermark bigint, head text, pending boolean, restore_required boolean, proof uuid)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT g.is_open, g.watermark::bigint, g.head::text, g.pending IS NOT NULL, g.restore_required, g.brain_inventory_proof_id
  FROM v2.recovery_gate g WHERE g.singleton FOR UPDATE
$$;
GRANT CREATE ON SCHEMA v2 TO v2_recovery;
ALTER FUNCTION v2.lock_deployment_transition_gate() OWNER TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_recovery;
REVOKE ALL ON FUNCTION v2.lock_deployment_transition_gate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.lock_deployment_transition_gate() TO v2_provision;

-- Workflow projections can advance without changing the recovery gate. Refuse a
-- busy baseline rather than waiting while holding the gate that writers may need.
CREATE FUNCTION v2.freeze_deployment_transition_baseline() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
BEGIN
  LOCK TABLE v2.goals, v2.goal_heads, v2.request_bindings IN SHARE MODE NOWAIT;
END $$;
REVOKE ALL ON FUNCTION v2.freeze_deployment_transition_baseline() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.freeze_deployment_transition_baseline() TO v2_provision;
