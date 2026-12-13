ALTER TABLE v2.caller_grant_reissue_receipts
  ADD COLUMN predecessor_create v2.id,
  ADD FOREIGN KEY (scope_id,predecessor_create) REFERENCES v2.grant_epochs,
  ADD UNIQUE (scope_id,predecessor_create),
  ADD CONSTRAINT caller_grant_reissue_create_shape CHECK (
    CASE WHEN predecessor_create IS NULL THEN
      NOT (body->'claims'->'predecessors' ? 'goal.create')
      AND NOT (body->'claims' ? 'priorReceiptDigest')
      AND NOT (body->'grants' ? 'goal.create')
      AND NOT (body->'successors' ? 'goal.create')
    ELSE (
      predecessor_create=body->'claims'->'predecessors'->'goal.create'->>'grantId'
      AND predecessor_create NOT IN (predecessor_control,predecessor_read)
      AND predecessor_control=body#>>'{claims,predecessors,goal.control.owner,grantId}'
      AND predecessor_read=body#>>'{claims,predecessors,goal.read,grantId}'
      AND body->'grants' ?& ARRAY['goal.create','goal.control.owner','goal.read']
      AND body->'successors' ?& ARRAY['goal.create','goal.control.owner','goal.read']
    ) IS TRUE END
  );

-- The continuation must carry the Goal's original create grant.
GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.caller_grant_reissue_original_create(s text, goal text, grant_key text, rev bigint, epoch bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT session_user = 'g5_provision' AND v2.setting('role') = 'owner' AND s = v2.selected_scope() AND EXISTS (
    SELECT 1 FROM v2.inbox i JOIN v2.policy_decisions d
      USING (scope_id,goal_id,command_id,actor_id,principal_id)
    WHERE (i.scope_id,i.goal_id,i.body->>'sequence') = (s,goal,'1')
      AND (d.environment_id,d.actor_id,d.principal_id,d.channel) =
        (v2.setting('environment'),v2.setting('actor'),v2.setting('principal'),'cli')
      AND (d.operation,d.outcome,d.binding_kind) = ('goal.create','allow','command')
      AND (d.grant_id,d.grant_revision,d.grant_epoch) = (grant_key,rev,epoch)
  )
$$;
ALTER FUNCTION v2.caller_grant_reissue_original_create(text,text,text,bigint,bigint) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.caller_grant_reissue_original_create(text,text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.caller_grant_reissue_original_create(text,text,text,bigint,bigint) TO v2_provision;

-- A legacy bind still authorizes goal.create against the current grant before
-- replay. Prove that only the grant ref changed in the recorded create request.
GRANT SELECT ON v2.caller_grant_reissue_receipts TO v2_policy;
CREATE POLICY caller_grant_reissue_create_replay ON v2.caller_grant_reissue_receipts FOR SELECT TO v2_policy
  USING (session_user = 'g5_exec_app' AND scope_id = v2.selected_scope() AND predecessor_create IS NOT NULL);

GRANT CREATE ON SCHEMA v2 TO v2_policy;
CREATE FUNCTION v2.policy_legacy_create_replay(goal_key text, command_key text, command_hash text, operation_name text,
  policy_request text, target text, correlation text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, v2, pg_temp AS $$
  SELECT operation_name = 'goal.create' AND v2.binding('command')
    AND EXISTS (
      SELECT 1 FROM v2.inbox i JOIN v2.policy_decisions d
        USING (scope_id, goal_id, command_id, actor_id, principal_id)
      WHERE (i.scope_id, i.goal_id, i.command_id, i.request_hash) =
        (v2.selected_scope(), goal_key, command_key, command_hash)
        AND (d.actor_id, d.principal_id, d.channel, d.environment_id) =
        (v2.setting('actor'), v2.setting('principal'), v2.setting('channel'), v2.setting('environment'))
        AND (d.outcome, d.binding_kind, d.operation, d.target_digest, d.correlation_id) =
        ('allow', 'command', operation_name, target, correlation)
        AND (d.request_digest = policy_request OR (
          session_user = 'g5_exec_app'
          AND v2.setting('role') = 'owner' AND v2.setting('channel') = 'cli' AND v2.setting('purpose') = 'planning'
          AND i.body->>'sequence' = '1'
          AND EXISTS (
            SELECT 1 FROM v2.caller_grant_reissue_receipts r
            JOIN v2.grants g ON (g.scope_id,g.grant_id)=(r.scope_id,r.body#>>'{successors,goal.create,grantId}')
            JOIN v2.grant_epochs e ON (e.scope_id,e.grant_id,e.revision,e.revoke_epoch,e.policy_version) =
              (g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)
            CROSS JOIN LATERAL (
              SELECT jsonb_build_object('version',1,'operation','goal.create','purpose','planning','approval',NULL,
                'expectedRevision',0,'correlationId',correlation,'resource',
                jsonb_build_object('scope',i.body#>'{path,scope}','kind','goal','resourceId',goal_key)) AS body
            ) request
            WHERE (r.scope_id,r.goal_id,r.environment_id) = (i.scope_id,i.goal_id,d.environment_id)
              AND (r.body#>>'{claims,policyDigest}',r.body#>>'{claims,owner,actorId}',
                r.body#>>'{claims,owner,principalId}',r.body#>>'{claims,ownerEpoch}') =
                (v2.setting('policy'),d.actor_id,d.principal_id,v2.setting('epoch'))
              AND (d.grant_id,d.grant_revision,d.grant_epoch) = (r.predecessor_create,
                (r.body#>>'{claims,predecessors,goal.create,revision}')::bigint,
                (r.body#>>'{claims,predecessors,goal.create,revokeEpoch}')::bigint)
              AND (g.revision,g.revoke_epoch) = ((r.body#>>'{successors,goal.create,revision}')::bigint,
                (r.body#>>'{successors,goal.create,revokeEpoch}')::bigint)
              AND (g.resource_kind,g.resource_id,g.action,g.purpose,g.issued_policy_digest) =
                ('goal',goal_key,'create','planning',v2.setting('policy'))
              AND g.issued_at <= statement_timestamp() AND g.expires_at > statement_timestamp()
              AND NOT EXISTS (SELECT 1 FROM v2.denials
                WHERE scope_id=r.scope_id AND kind='revoke_grant' AND target_id IN (r.predecessor_create,g.grant_id))
              AND d.request_digest = v2.g5_canonical_digest(request.body ||
                jsonb_build_object('grant',r.body#>'{claims,predecessors,goal.create}'))
              AND policy_request = v2.g5_canonical_digest(request.body ||
                jsonb_build_object('grant',r.body#>'{successors,goal.create}'))
          )
        ))
    )
$$;
ALTER FUNCTION v2.policy_legacy_create_replay(text,text,text,text,text,text,text) OWNER TO v2_policy;
REVOKE ALL ON FUNCTION v2.policy_legacy_create_replay(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.policy_legacy_create_replay(text,text,text,text,text,text,text) TO v2_app;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
