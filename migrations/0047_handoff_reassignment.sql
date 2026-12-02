-- The command has already bound the Goal, wait and task under its Goal lock.
-- Keep membership, identity and grant readback in the same recovery-fenced transaction.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.handoff_reassignment_grants(row_scope text, task_key text, recipient_digest text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.owned(row_scope, 'command') AND v2.setting('role') = 'owner' AND (
    SELECT count(*) = 1 FROM (
      SELECT 1
      FROM v2.grants source
      JOIN v2.grants destination ON (destination.scope_id, destination.resource_kind, destination.resource_id,
        destination.capability_id, destination.purpose, destination.policy_version, destination.export_allowed) =
        (source.scope_id, source.resource_kind, source.resource_id,
        source.capability_id, source.purpose, source.policy_version, source.export_allowed)
      JOIN v2.memberships member ON (member.scope_id, member.actor_id, member.principal_id) =
        (destination.grantee_scope, destination.grantee_actor, destination.grantee_principal)
      WHERE (source.scope_id, source.resource_kind, source.resource_id, source.action, source.purpose) =
        (row_scope, 'task', task_key, 'reassign_handoff', 'execution')
        AND (source.grantee_scope, source.grantee_actor, source.grantee_principal) =
          (row_scope, v2.setting('actor'), v2.setting('principal'))
        AND destination.action = 'receive_handoff' AND destination.grantee_scope = row_scope
        AND member.active AND member.epoch::text = v2.setting('epoch')
        AND 'execution' = ANY(member.purposes) AND 'command' = ANY(member.privileges)
        -- IDs contain only ASCII characters requiring no JSON escaping, and actorId sorts first.
        AND encode(sha256(convert_to('{"actorId":"' || member.actor_id
          || '","principalId":"' || member.principal_id || '"}', 'UTF8')), 'hex') = recipient_digest
        AND EXISTS (
          SELECT 1 FROM v2.identity_bindings identity
          WHERE (identity.scope_id, identity.actor_id, identity.principal_id, identity.epoch) =
            (member.scope_id, member.actor_id, member.principal_id, member.epoch)
            AND identity.active AND identity.channel <> 'gogo_telegram'
            AND (member.role = 'admin') = (identity.named_by IS NOT NULL)
        )
        AND v2.live_grant(row_scope, source.grant_id, source.revision, source.revoke_epoch,
          source.grantee_actor, source.grantee_principal, row_scope, 'task', task_key, source.action, source.purpose,
          source.capability_id, source.policy_version)
        AND v2.live_grant(row_scope, destination.grant_id, destination.revision, destination.revoke_epoch,
          destination.grantee_actor, destination.grantee_principal, row_scope, 'task', task_key, destination.action,
          destination.purpose, destination.capability_id, destination.policy_version)
      LIMIT 2
    ) AS candidates
  )
$$;
ALTER FUNCTION v2.handoff_reassignment_grants(text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.handoff_reassignment_grants(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.handoff_reassignment_grants(text,text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
