CREATE FUNCTION v2.company_goal_evidence(goal_scope text, artifact_scope text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
  SELECT split_part(goal_scope, '|', 1) = 'organization'
    AND artifact_scope = concat('organization|', split_part(goal_scope, '|', 2), '||')
$$;
GRANT EXECUTE ON FUNCTION v2.company_goal_evidence(text,text),
  v2.can_artifact(text,text,text,bigint) TO v2_provision;

DO $$
DECLARE scope_check name;
BEGIN
  SELECT conname INTO STRICT scope_check FROM pg_constraint
    WHERE conrelid = 'v2.goal_evidence_bindings'::regclass AND contype = 'c';
  EXECUTE format('ALTER TABLE v2.goal_evidence_bindings DROP CONSTRAINT %I', scope_check);
END $$;
ALTER TABLE v2.goal_evidence_bindings ADD CONSTRAINT goal_evidence_binding_scope
  CHECK (artifact_scope_id = scope_id OR v2.company_goal_evidence(scope_id,artifact_scope_id)) NOT VALID;

-- The existing read policy checks the Goal tenant and can_artifact. For Company evidence,
-- can_artifact requires a live grant for the primary lineage and checks every linked document.
ALTER POLICY goal_evidence_provision ON v2.goal_evidence_bindings WITH CHECK (
  artifact_scope_id = scope_id OR (
    (v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch'))
    AND v2.can_artifact(artifact_scope_id,brain_id,evidence_id,revision)
  )
);

ALTER TABLE v2.goal_heads ADD COLUMN intake_digest v2.digest;
GRANT UPDATE (intake_digest) ON v2.goal_heads TO v2_app;

-- Recovery uses the reader's tenant settings. UPDATE visibility permits a row lock,
-- while WITH CHECK (false) prevents the provisioner from modifying the head.
CREATE POLICY evidence_head_read ON v2.goal_heads FOR SELECT TO v2_provision USING (
  v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch')
);
CREATE POLICY evidence_head_lock ON v2.goal_heads FOR UPDATE TO v2_provision USING (
  v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch')
) WITH CHECK (false);
GRANT SELECT (scope_id,goal_id,plan_id), UPDATE (intake_digest) ON v2.goal_heads TO v2_provision;
CREATE POLICY evidence_plan_read ON v2.plan_versions FOR SELECT TO v2_provision USING (
  v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch')
);
CREATE POLICY evidence_approval_read ON v2.approvals FOR SELECT TO v2_provision USING (
  v2.owned(scope_id,'goal_read') OR v2.owned(scope_id,'command') OR v2.owned(scope_id,'dispatch')
);
GRANT SELECT (scope_id,goal_id,plan_id,digest) ON v2.plan_versions TO v2_provision;
GRANT SELECT (scope_id,goal_id,plan_id,plan_digest,task_id,decision_sequence,body) ON v2.approvals TO v2_provision;
