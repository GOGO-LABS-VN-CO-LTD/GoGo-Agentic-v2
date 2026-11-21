-- Narrow readbacks for the policy services. Keep the S2 writer and recovery cut immutable.
GRANT CREATE ON SCHEMA v2 TO v2_policy, v2_recovery;

CREATE FUNCTION v2.policy_facts()
RETURNS TABLE (role text, active boolean, epoch v2.counter, purposes v2.id[], privileges text[],
  environment_id v2.id, policy_digest v2.digest, now timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT m.role, m.active, m.epoch, m.purposes, m.privileges, d.environment_id, d.policy_digest, statement_timestamp()
  FROM v2.memberships m LEFT JOIN v2.deployment d ON d.singleton
  WHERE (m.scope_id, m.actor_id, m.principal_id) = (v2.selected_scope(), v2.setting('actor'), v2.setting('principal'))
$$;
ALTER FUNCTION v2.policy_facts() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.policy_facts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_facts() TO v2_app, v2_runtime_admin, v2_recovery;

CREATE FUNCTION v2.policy_mutation_fence(expected_watermark bigint, expected_head text)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT is_open AND watermark = expected_watermark AND head = expected_head
  FROM v2.recovery_gate WHERE singleton FOR UPDATE
$$;
ALTER FUNCTION v2.policy_mutation_fence(bigint,text) OWNER TO v2_recovery;
REVOKE ALL ON FUNCTION v2.policy_mutation_fence(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_mutation_fence(bigint,text) TO v2_runtime_admin;

-- Return only the specified live caller grant and its ancestors, after resource/purpose matching.
CREATE FUNCTION v2.policy_caller_grants(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  resource_type text, resource_key text, requested_action text, privilege text)
RETURNS TABLE (body jsonb) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  WITH RECURSIVE chain AS (
    SELECT g.body, g.parent_id, g.parent_revision, g.parent_epoch, 0 AS depth
    FROM v2.grants g
    WHERE (g.scope_id, g.grant_id, g.revision, g.revoke_epoch) = (row_scope, grant_key, grant_revision, grant_epoch)
      AND (g.resource_kind, g.resource_id, g.action, g.purpose) =
        (resource_type, resource_key, requested_action, v2.setting('purpose'))
      AND (row_scope = v2.selected_scope() OR
        (privilege IN ('read','export') AND resource_type IN ('brain','source','document','memory')))
      AND v2.binding(privilege)
      AND v2.live_grant(row_scope, grant_key, grant_revision, grant_epoch, v2.setting('actor'), v2.setting('principal'),
        v2.selected_scope(), resource_type, resource_key, requested_action, v2.setting('purpose'),
        g.capability_id, g.policy_version, g.approval_goal_id, g.approval_plan_id, g.approval_task_id)
    UNION ALL
    SELECT p.body, p.parent_id, p.parent_revision, p.parent_epoch, c.depth + 1
    FROM chain c JOIN v2.grants p
      ON (p.scope_id, p.grant_id, p.revision, p.revoke_epoch) =
         (row_scope, c.parent_id, c.parent_revision, c.parent_epoch)
    WHERE c.depth < 3
  )
  SELECT chain.body FROM chain ORDER BY depth
$$;
ALTER FUNCTION v2.policy_caller_grants(text,text,bigint,bigint,text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.policy_caller_grants(text,text,bigint,bigint,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_caller_grants(text,text,bigint,bigint,text,text,text,text) TO v2_app;

CREATE FUNCTION v2.policy_revocation_target(grant_key text, grant_revision bigint, grant_epoch bigint)
RETURNS TABLE (resource jsonb, grantor jsonb, grantor_active boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT g.body#>'{capability,resource}', g.body->'grantor', m.active
  FROM v2.grants g JOIN v2.memberships m
    ON (m.scope_id, m.actor_id, m.principal_id) = (g.grantor_scope, g.grantor_actor, g.grantor_principal)
  WHERE (g.scope_id, g.grant_id, g.revision, g.revoke_epoch) = (v2.selected_scope(), grant_key, grant_revision, grant_epoch)
    AND v2.setting('purpose') = 'access-control' AND v2.binding('command')
$$;
ALTER FUNCTION v2.policy_revocation_target(text,bigint,bigint) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.policy_revocation_target(text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_revocation_target(text,bigint,bigint) TO v2_recovery;

-- Recovery can prove the existing authorization while the tenant gate is closed.
CREATE POLICY pending_revocation_receipt ON v2.policy_decisions FOR SELECT TO v2_policy
  USING (operation = 'grant.revoke' AND outcome = 'allow');
GRANT SELECT (scope_id, operation, outcome, command_id, binding_kind, grant_id) ON v2.policy_decisions TO v2_policy;
CREATE FUNCTION v2.has_pending_revocation_receipt() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM v2.recovery_gate r JOIN v2.policy_decisions d
    ON d.command_id = r.pending->>'commandId' AND d.scope_id = v2.json_scope(r.pending->'scope')
      AND d.grant_id = r.pending->>'targetId'
    WHERE r.singleton AND NOT r.is_open AND r.pending->>'kind' = 'revoke_grant'
      AND d.operation = 'grant.revoke' AND d.outcome = 'allow' AND d.binding_kind = 'policy_mutation')
$$;
ALTER FUNCTION v2.has_pending_revocation_receipt() OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.has_pending_revocation_receipt() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.has_pending_revocation_receipt() TO v2_recovery;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy, v2_recovery;

-- A read-only membership can prove its own Goal or scope read grant to the S2 receipt writer.
CREATE OR REPLACE FUNCTION v2.control_grant(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  actor text, principal text, resource_type text, resource_key text, requested_action text,
  purpose text, capability text, policy text, approval_goal text, approval_plan text, approval_task text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT (v2.owned(row_scope, 'command') OR v2.owned(row_scope, 'dispatch')
    OR (v2.owned(row_scope, 'goal_read') AND requested_action = 'read'
      AND num_nonnulls(grant_key, grant_revision, grant_epoch) = 3
      AND resource_type IN ('goal','organization','personal_domain','workspace','product')
      AND (actor, principal, purpose) = (v2.setting('actor'), v2.setting('principal'), v2.setting('purpose'))))
    AND (EXISTS (SELECT 1 FROM v2.memberships m WHERE
      (m.scope_id, m.actor_id, m.principal_id) = (row_scope, actor, principal) AND m.active))
    AND v2.live_grant(row_scope, grant_key, grant_revision, grant_epoch, actor, principal, row_scope,
      resource_type, resource_key, requested_action, purpose, capability, policy, approval_goal, approval_plan, approval_task)
$$;

-- The same exact-ref live readback covers memory and tool grants used by the policy registry.
CREATE OR REPLACE FUNCTION v2.evidence_grant(row_scope text, grant_key text, grant_revision bigint, grant_epoch bigint,
  resource_type text, resource_key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT v2.setting('action') IN ('read','export') AND v2.binding(v2.setting('action'))
    AND (resource_type IN ('repository','brain','source','document','memory')
      OR (resource_type = 'tool' AND row_scope = v2.selected_scope() AND v2.setting('action') = 'read'))
    AND v2.live_grant(row_scope, grant_key, grant_revision, grant_epoch,
      v2.setting('actor'), v2.setting('principal'), v2.selected_scope(),
      resource_type, resource_key, v2.setting('action'), v2.setting('purpose'))
$$;
