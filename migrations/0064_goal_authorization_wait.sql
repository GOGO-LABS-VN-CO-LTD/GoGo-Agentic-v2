-- Classify expiry only when the exact approval grant chain still matches
-- the current membership, epoch, policy and revocation records.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.expired_approval_grant(
  row_scope text, approval_goal text, approval_plan text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, capability text, policy text
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  WITH RECURSIVE matching AS NOT MATERIALIZED (
    SELECT g.* FROM v2.grants g JOIN v2.grant_epochs e USING (scope_id, grant_id, revision, revoke_epoch, policy_version)
    JOIN v2.memberships issuer ON (issuer.scope_id, issuer.actor_id, issuer.principal_id) =
      (g.grantor_scope, g.grantor_actor, g.grantor_principal) AND issuer.active
    WHERE g.scope_id = row_scope AND g.grantee_scope = row_scope AND g.policy_version = policy
      AND (g.capability_id, g.resource_kind, g.resource_id, g.action, g.purpose) =
        (capability, 'approval', approval_plan, 'approve', 'owner-review')
      AND (g.approval_goal_id, g.approval_plan_id) = (approval_goal, approval_plan)
      AND g.approval_task_id IS NULL AND g.issued_at <= statement_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.denials d
        WHERE (d.scope_id, d.kind, d.target_id) = (g.scope_id, 'revoke_grant', g.grant_id))
  ), chain AS (
    SELECT g.*, ARRAY[g.grant_id::text] AS visited FROM matching g
    JOIN v2.memberships recipient ON (recipient.scope_id, recipient.actor_id, recipient.principal_id) =
      (g.grantee_scope, g.grantee_actor, g.grantee_principal) AND recipient.active
    WHERE (g.grant_id, g.revision, g.revoke_epoch) = (grant_key, grant_revision, grant_epoch)
      AND (g.grantee_actor, g.grantee_principal) = (actor, principal)
      AND g.expires_at <= statement_timestamp()
    UNION ALL
    SELECT parent.*, child.visited || parent.grant_id::text FROM chain child JOIN matching parent
      ON (parent.grant_id, parent.revision, parent.revoke_epoch) = (child.parent_id, child.parent_revision, child.parent_epoch)
      AND (parent.grantee_scope, parent.grantee_actor, parent.grantee_principal) =
        (child.grantor_scope, child.grantor_actor, child.grantor_principal)
    WHERE parent.delegation_allowed AND (NOT child.export_allowed OR parent.export_allowed)
      AND child.issued_at >= parent.issued_at AND child.expires_at <= parent.expires_at
      AND NOT parent.grant_id::text = ANY(child.visited)
  )
  SELECT v2.setting('role') = 'service' AND v2.setting('channel') = 'worker' AND v2.owned(row_scope, 'command')
    AND split_part(row_scope, '|', 1) <> 'personal_domain'
    AND EXISTS (SELECT 1 FROM chain WHERE parent_id IS NULL)
$$;
ALTER FUNCTION v2.expired_approval_grant(text,text,text,text,bigint,bigint,text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.expired_approval_grant(text,text,text,text,bigint,bigint,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.expired_approval_grant(text,text,text,text,bigint,bigint,text,text,text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
