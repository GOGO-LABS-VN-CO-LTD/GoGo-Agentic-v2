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

-- The caller has matched the committed plan and approval under the locked gate.
-- Use the same historical root predicates as run_renewal_tip: expiry today
-- is allowed, but revoked or superseded authority cannot start a renewal.
CREATE FUNCTION v2.deployment_transition_renewal_root(s text, goal text, root_kind text,
  root_id text, root_revision bigint, root_epoch bigint, plan_body jsonb, approval_body jsonb)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM v2.grants g JOIN v2.grant_epochs e USING (scope_id,grant_id,revision,revoke_epoch,policy_version)
    JOIN v2.memberships issuer ON (issuer.scope_id,issuer.actor_id,issuer.principal_id)
      = (g.grantor_scope,g.grantor_actor,g.grantor_principal)
    JOIN v2.memberships recipient ON (recipient.scope_id,recipient.actor_id,recipient.principal_id)
      = (g.grantee_scope,g.grantee_actor,g.grantee_principal)
    WHERE session_user = 'g5_provision'
      AND (g.scope_id,g.grant_id,g.revision,g.revoke_epoch) = (s,root_id,root_revision,root_epoch)
      AND issuer.active AND recipient.active AND g.parent_id IS NULL AND g.grantee_scope = s
      AND (g.grantor_scope,g.grantor_actor,g.grantor_principal)
        = (s,approval_body#>>'{owner,actorId}',approval_body#>>'{owner,principalId}')
      AND g.issued_at <= statement_timestamp()
      AND g.issued_at <= (approval_body->>'decidedAt')::timestamptz
      AND g.expires_at > (approval_body->>'decidedAt')::timestamptz
      AND NOT EXISTS (SELECT 1 FROM v2.denials d
        WHERE (d.scope_id,d.kind,d.target_id) = (s,'revoke_grant',g.grant_id))
      AND g.resource_kind = root_kind
      AND ((root_kind = 'approval' AND g.approval_goal_id = goal AND g.approval_task_id IS NULL
          AND (g.grantee_actor,g.grantee_principal) = (g.grantor_actor,g.grantor_principal)
          AND g.action = 'approve' AND g.purpose = 'owner-review'
          AND (approval_body#>>'{authorization,grantId}',approval_body#>>'{authorization,revision}',
            approval_body#>>'{authorization,revokeEpoch}') = (root_id,root_revision::text,root_epoch::text))
        OR (g.purpose = 'execution' AND (root_kind,g.action) IN (('agent','use'),('repository','dispatch'))
          AND (g.grantee_actor,g.grantee_principal) = (plan_body#>>'{requestedBy,actorId}',plan_body#>>'{requestedBy,principalId}')
          AND EXISTS (SELECT 1 FROM jsonb_array_elements(plan_body->'tasks') AS plan_tasks(plan_task)
            CROSS JOIN LATERAL jsonb_array_elements(plan_task->'allowedActions') AS plan_actions(allowed_action)
            WHERE allowed_action->'capability' = g.body->'capability'
              AND (allowed_action#>>'{grant,grantId}',allowed_action#>>'{grant,revision}',allowed_action#>>'{grant,revokeEpoch}')
                = (root_id,root_revision::text,root_epoch::text))))
  )
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.deployment_transition_renewal_root(text,text,text,text,bigint,bigint,jsonb,jsonb) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.deployment_transition_renewal_root(text,text,text,text,bigint,bigint,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.deployment_transition_renewal_root(text,text,text,text,bigint,bigint,jsonb,jsonb) TO v2_provision;
