-- #587: a claim checkpoint stays resumable when the Goal head moved only by run renewals after it was written.
-- The dispatch worker proves each step from the renewal's own audit row, inbox receipt and signed edge. It cannot
-- read those tables, so this definer returns them for the checkpoint Goal only, to the claim-successor worker only.
-- Read-only: nothing here writes, and a missing row comes back as NULL for the caller to refuse.
GRANT SELECT (scope_id,goal_id,sequence,command_id,purpose,event_kind,reference_digest) ON v2.audit TO v2_policy;
CREATE POLICY renewal_resume_audit ON v2.audit FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope());
GRANT EXECUTE ON FUNCTION v2.claim_successor_dispatch(text,v2.id) TO v2_policy;

CREATE FUNCTION v2.claim_checkpoint_renewals(s text, goal v2.id, after_sequence bigint, through_sequence bigint)
RETURNS TABLE (step bigint, audit_command text, audit_kind text, audit_reference text, inbox_body jsonb,
  renewal_environment text, renewal_goal text, renewal_plan text, renewal_approval text,
  predecessor_id text, predecessor_revision bigint, predecessor_epoch bigint,
  successor_id text, successor_revision bigint, successor_epoch bigint, renewal_policy text, renewal_proof jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  -- Output names differ from every column: a column wins over an output name of the same spelling.
  SELECT a.sequence, a.command_id, a.event_kind, a.reference_digest, i.body,
    r.environment_id, r.goal_id, r.plan_digest, r.approval_id,
    r.predecessor, r.predecessor_revision, r.predecessor_epoch,
    r.successor, r.successor_revision, r.successor_epoch, r.policy_digest, r.proof
  FROM v2.audit a
  LEFT JOIN v2.inbox i ON (i.scope_id,i.goal_id,i.command_id)=(a.scope_id,a.goal_id,a.command_id)
  LEFT JOIN v2.run_renewals r ON (r.scope_id,r.command_id)=(a.scope_id,a.command_id)
  WHERE (a.scope_id,a.goal_id,a.purpose)=(s,goal,'command') AND a.sequence > after_sequence AND a.sequence <= through_sequence
    AND through_sequence - after_sequence <= 256
    AND goal = v2.setting('checkpoint_goal') AND v2.claim_successor_dispatch(s,goal)
  ORDER BY a.sequence
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.claim_checkpoint_renewals(text,v2.id,bigint,bigint) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.claim_checkpoint_renewals(text,v2.id,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.claim_checkpoint_renewals(text,v2.id,bigint,bigint) TO v2_app;
