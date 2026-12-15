CREATE OR REPLACE FUNCTION v2.issue_root_grant(grant_body jsonb, watermark bigint, head_hash text, receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
DECLARE g v2.grants%ROWTYPE;
BEGIN
  PERFORM 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE;
  PERFORM v2.require_policy_mutation(watermark, head_hash, ARRAY['cli','api'], true);

  g := v2.policy_grant_row(grant_body);
  IF grant_body->>'kind' IS DISTINCT FROM 'direct' OR grant_body->>'parent' IS NOT NULL
      OR (g.scope_id, g.grantor_actor::text, g.grantor_principal::text)
         IS DISTINCT FROM (g.grantor_scope, v2.setting('actor'), v2.setting('principal'))
      OR (g.resource_kind NOT IN ('agent','task','tool','brain','source','document','memory','repository','approval')
        AND NOT (g.resource_kind = 'usage' AND g.action = 'append' AND g.purpose = 'metering'
          AND g.grantee_scope = g.scope_id AND NOT g.delegation_allowed AND NOT g.export_allowed
          AND g.expires_at = g.issued_at + interval '24 hours'
          AND EXISTS (SELECT 1 FROM v2.memberships m
            WHERE (m.scope_id,m.actor_id,m.principal_id) = (g.grantee_scope,g.grantee_actor,g.grantee_principal)
              AND m.active AND m.role = 'service' AND 'metering' = ANY(m.purposes) AND 'finance' = ANY(m.privileges))))
      OR g.issued_at > statement_timestamp() OR g.expires_at <= statement_timestamp()
      OR NOT v2.policy_grantee_active(g) OR v2.personal_grant_owner(g, g.grantor_principal) IS NOT TRUE THEN
    RAISE EXCEPTION 'root_grant_not_authorized' USING ERRCODE = '42501';
  END IF;

  -- The control CLI derives the capability ID from the complete signed claims.
  -- A committed retry must match the original grant and still be live.
  IF session_user = 'g5_control' AND g.capability_id ~ '^g5-pilot-[0-9a-f]{64}$'
      AND (g.resource_kind,g.action,g.purpose) IN (('usage','append','metering'),('task','verify','verify'))
      AND EXISTS (SELECT 1 FROM v2.grants existing
        WHERE (existing.scope_id,existing.grant_id) = (g.scope_id,g.grant_id)) THEN
    IF EXISTS (SELECT 1 FROM v2.grants existing
        WHERE (existing.scope_id,existing.grant_id) = (g.scope_id,g.grant_id)
          AND existing.body = grant_body AND existing.issued_policy_digest = v2.setting('policy'))
        AND v2.live_grant(g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.grantee_actor,g.grantee_principal,
          g.grantee_scope,g.resource_kind,g.resource_id,g.action,g.purpose,g.capability_id,g.policy_version) THEN
      RETURN;
    END IF;
    RAISE EXCEPTION 'root_grant_not_authorized' USING ERRCODE = '42501';
  END IF;

  PERFORM v2.store_policy_grant(g);
  PERFORM v2.append_policy_decision(receipt, 'grant.issue_root', 'allow', 'allow',
    jsonb_build_object('kind', 'policy_mutation', 'commandId', receipt->>'commandId'), grant_body);
END $$;
