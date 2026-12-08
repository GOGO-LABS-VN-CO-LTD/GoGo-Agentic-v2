-- Preserve denial deduplication by decision ID. Keep the command uniqueness constraint name on collision.
CREATE OR REPLACE FUNCTION v2.append_policy_decision(receipt jsonb, operation text, outcome text, code text,
  binding jsonb, grant_ref jsonb) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE
  conflict_schema text;
  conflict_table text;
  conflict_constraint text;
BEGIN
  INSERT INTO v2.policy_decisions (decision_id, scope_id, actor_id, principal_id, role, session_id, channel,
    environment_id, operation, outcome, code, policy_digest, request_digest, target_digest,
    grant_id, grant_revision, grant_epoch, deny_watermark, correlation_id,
    binding_kind, goal_id, command_id, attempt_id, lease_id, lease_epoch, invocation_id)
  VALUES (receipt->>'decisionId', v2.selected_scope(), v2.setting('actor'), v2.setting('principal'),
    v2.setting('role'), v2.setting('session'), v2.setting('channel'), v2.setting('environment'), operation,
    outcome, code, v2.setting('policy'), receipt->>'requestDigest', receipt->>'targetDigest',
    grant_ref->>'grantId', (grant_ref->>'revision')::bigint, (grant_ref->>'revokeEpoch')::bigint,
    v2.setting('watermark')::bigint, receipt->>'correlationId', binding->>'kind', binding->>'goalId',
    binding->>'commandId', binding->>'attemptId', binding->>'leaseId', (binding->>'leaseEpoch')::bigint,
    binding->>'invocationId');
EXCEPTION WHEN unique_violation THEN
  GET STACKED DIAGNOSTICS conflict_schema = SCHEMA_NAME, conflict_table = TABLE_NAME,
    conflict_constraint = CONSTRAINT_NAME;
  IF outcome IS DISTINCT FROM 'deny' OR (conflict_schema, conflict_table, conflict_constraint)
    IS DISTINCT FROM ('v2', 'policy_decisions', 'policy_decisions_pkey') THEN
    RAISE;
  END IF;
END $$;
