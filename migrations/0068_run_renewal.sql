-- The signed edge is append-only. A grant cannot fork or belong to two runs.
CREATE TABLE v2.run_renewals (
  environment_id v2.id NOT NULL, scope_id text NOT NULL, goal_id v2.id NOT NULL,
  plan_digest v2.digest NOT NULL, approval_id v2.id NOT NULL, command_id v2.id NOT NULL,
  nonce v2.id NOT NULL, predecessor v2.id NOT NULL, predecessor_revision bigint NOT NULL,
  predecessor_epoch bigint NOT NULL, successor v2.id NOT NULL, successor_revision bigint NOT NULL,
  successor_epoch bigint NOT NULL, policy_digest v2.digest NOT NULL, proof jsonb NOT NULL,
  PRIMARY KEY (scope_id,command_id), CONSTRAINT run_renewals_environment_id_nonce_key UNIQUE (environment_id,nonce),
  UNIQUE (scope_id,predecessor), UNIQUE (scope_id,successor),
  FOREIGN KEY (scope_id,predecessor,predecessor_revision,predecessor_epoch) REFERENCES v2.grants,
  FOREIGN KEY (scope_id,successor,successor_revision,successor_epoch) REFERENCES v2.grants,
  FOREIGN KEY (scope_id,goal_id,command_id) REFERENCES v2.inbox(scope_id,goal_id,command_id) DEFERRABLE INITIALLY DEFERRED
);
ALTER TABLE v2.run_renewals ENABLE ROW LEVEL SECURITY;
ALTER TABLE v2.run_renewals FORCE ROW LEVEL SECURITY;
CREATE POLICY renewal_read ON v2.run_renewals FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope());
GRANT SELECT ON v2.run_renewals TO v2_policy;
CREATE POLICY renewal_write ON v2.run_renewals FOR INSERT TO v2_owner
  WITH CHECK (session_user='g5_control' AND v2.owned(scope_id,'command')
    AND environment_id=v2.setting('environment') AND v2.setting('role')='owner' AND v2.setting('channel')='cli');

GRANT SELECT ON v2.request_bindings,v2.request_revisions TO v2_policy;
GRANT SELECT (scope_id,goal_id,plan_id,workflow_key,recovery_generation) ON v2.goal_heads TO v2_policy;
CREATE POLICY renewal_tip_head ON v2.goal_heads FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope());
CREATE POLICY renewal_command_head ON v2.goal_heads FOR SELECT TO v2_owner
  USING (session_user='g5_control' AND v2.owned(scope_id,'command'));
CREATE POLICY renewal_lookup ON v2.request_bindings FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope());
CREATE POLICY renewal_lookup ON v2.request_revisions FOR SELECT TO v2_policy USING (scope_id=v2.selected_scope());

-- Walk from the historical decision to its tip. Every node must still match
-- its epoch, issuer and denials. Only expiry may be relaxed along this chain.
CREATE FUNCTION v2.run_renewal_tip(s text, goal text, plan_hash text, approval text,
  root_id text, root_revision bigint, root_epoch bigint) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  -- Output names differ from every parameter: a column wins over a parameter of the same name.
  WITH RECURSIVE decision AS (
    SELECT a.body AS decided, p.body AS decided_plan, h.workflow_key, h.recovery_generation, g.owner_actor, g.owner_id
    FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
    JOIN LATERAL (SELECT d.* FROM v2.approvals d
      WHERE (d.scope_id,d.goal_id,d.plan_id)=(p.scope_id,p.goal_id,p.plan_id)
        AND d.task_id IS NULL AND d.body->>'decision' IN ('approve','reject')
      ORDER BY d.decision_sequence DESC LIMIT 1) a ON true
    WHERE (h.scope_id,h.goal_id,p.digest,a.approval_id,a.plan_digest)=(s,goal,plan_hash,approval,plan_hash)
      AND (g.body->>'environmentId', a.body->>'decision', a.body->>'scopeEpoch')=
        (v2.setting('environment'),'approve',v2.setting('epoch'))
      AND (a.body#>>'{owner,actorId}',a.body#>>'{owner,principalId}')=(g.owner_actor,g.owner_id)
      AND (v2.owned(s,'command') OR v2.owned(s,'dispatch'))
  ), nodes AS NOT MATERIALIZED (
    SELECT g.* FROM v2.grants g JOIN v2.grant_epochs e USING(scope_id,grant_id,revision,revoke_epoch,policy_version)
    JOIN v2.memberships m ON (m.scope_id,m.actor_id,m.principal_id)=(g.grantor_scope,g.grantor_actor,g.grantor_principal)
    JOIN v2.memberships recipient ON (recipient.scope_id,recipient.actor_id,recipient.principal_id)=
      (g.grantee_scope,g.grantee_actor,g.grantee_principal)
    CROSS JOIN decision d
    WHERE g.scope_id=s AND m.active AND recipient.active AND g.parent_id IS NULL AND g.grantee_scope=s
      AND (g.grantor_scope,g.grantor_actor,g.grantor_principal)=(s,d.owner_actor,d.owner_id)
      AND g.issued_at<=statement_timestamp()
      AND NOT EXISTS (SELECT 1 FROM v2.denials WHERE (scope_id,kind,target_id)=(s,'revoke_grant',g.grant_id))
  ), chain AS (
    SELECT n.* FROM nodes n CROSS JOIN decision d
    WHERE (n.grant_id,n.revision,n.revoke_epoch)=(root_id,root_revision,root_epoch)
      AND n.issued_at <= (d.decided->>'decidedAt')::timestamptz
      AND n.expires_at > (d.decided->>'decidedAt')::timestamptz
      AND ((n.resource_kind='approval' AND n.approval_goal_id=goal AND n.approval_task_id IS NULL
          AND (n.grantee_actor,n.grantee_principal)=(d.owner_actor,d.owner_id)
          AND n.action='approve' AND n.purpose='owner-review'
          AND (d.decided#>>'{authorization,grantId}',d.decided#>>'{authorization,revision}',d.decided#>>'{authorization,revokeEpoch}')
            =(root_id,root_revision::text,root_epoch::text))
        OR (n.purpose='execution' AND (n.resource_kind,n.action) IN (('agent','use'),('repository','dispatch'))
          AND (d.decided_plan#>>'{requestedBy,actorId}',d.decided_plan#>>'{requestedBy,principalId}')=(n.grantee_actor,n.grantee_principal)
          -- Name each element column: a bare alias would resolve to the grant's own action column.
          AND EXISTS (SELECT 1 FROM jsonb_array_elements(d.decided_plan->'tasks') AS plan_tasks(plan_task)
            CROSS JOIN LATERAL jsonb_array_elements(plan_task->'allowedActions') AS plan_actions(allowed_action)
            WHERE allowed_action->'capability'=n.body->'capability'
              AND (allowed_action#>>'{grant,grantId}',allowed_action#>>'{grant,revision}',allowed_action#>>'{grant,revokeEpoch}')
                =(root_id,root_revision::text,root_epoch::text))))
    UNION ALL
    SELECT n.* FROM chain p JOIN v2.run_renewals r
      ON (r.environment_id,r.scope_id,r.goal_id,r.plan_digest,r.approval_id)=(v2.setting('environment'),s,goal,plan_hash,approval)
      AND (r.predecessor,r.predecessor_revision,r.predecessor_epoch)=(p.grant_id,p.revision,p.revoke_epoch)
      AND r.policy_digest=v2.setting('policy') AND r.proof#>>'{claims,scopeEpoch}'=v2.setting('epoch')
      AND (r.proof#>>'{claims,requestRevision}')::bigint=(SELECT max(rr.request_revision)
        FROM v2.request_revisions rr JOIN v2.request_bindings b USING(environment_id,scope_id,request_namespace,request_id)
        WHERE (b.environment_id,b.scope_id,b.goal_id)=(r.environment_id,s,goal))
    JOIN nodes n ON (n.grant_id,n.revision,n.revoke_epoch)=(r.successor,r.successor_revision,r.successor_epoch)
    JOIN decision d ON r.proof#>>'{claims,logicalRunId}'='goal-' || d.workflow_key
      AND r.proof#>>'{claims,expectedGeneration}'=d.recovery_generation::text
    WHERE n.body - ARRAY['grantId','revision','revokeEpoch','issuedAt','expiresAt'] =
      p.body - ARRAY['grantId','revision','revokeEpoch','issuedAt','expiresAt']
  )
  SELECT c.body FROM chain c WHERE (v2.owned(s,'command') OR v2.owned(s,'dispatch'))
    AND NOT EXISTS (SELECT 1 FROM v2.run_renewals r WHERE (r.scope_id,r.predecessor)=(s,c.grant_id))
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.run_renewal_tip(text,text,text,text,text,bigint,bigint) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.run_renewal_tip(text,text,text,text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.run_renewal_tip(text,text,text,text,text,bigint,bigint) TO v2_app,v2_owner;

CREATE FUNCTION v2.covered_approval_grant(s text, goal text, plan_hash text, approval text,
  root_id text, root_revision bigint, root_epoch bigint, actor text, principal text, plan_id text,
  capability text, policy text, presented jsonb DEFAULT NULL) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT g->>'grantId' <> root_id AND (presented IS NULL OR
    (g->>'grantId',g->>'revision',g->>'revokeEpoch')=(presented->>'grantId',presented->>'revision',presented->>'revokeEpoch'))
    AND v2.control_grant(s,g->>'grantId',(g->>'revision')::bigint,(g->>'revokeEpoch')::bigint,
      actor,principal,'approval',plan_id,'approve','owner-review',capability,policy,goal,plan_id,NULL)
  FROM v2.run_renewal_tip(s,goal,plan_hash,approval,root_id,root_revision,root_epoch) g
$$;
REVOKE ALL ON FUNCTION v2.covered_approval_grant(text,text,text,text,text,bigint,bigint,text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.covered_approval_grant(text,text,text,text,text,bigint,bigint,text,text,text,text,text,jsonb) TO v2_app,v2_owner;

-- Resolve only an execution grant of this committed decision. Callers still provide the signed
-- action's exact capability and worker, and the tip must pass the ordinary live check.
CREATE FUNCTION v2.covered_builder_grant(s text, goal text, plan_hash text, approval text, task_id text,
  root_id text, root_revision bigint, root_epoch bigint, actor text, principal text,
  resource_kind text, resource_id text, action text, capability text, policy text DEFAULT NULL) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  SELECT jsonb_build_object('grantId',g->'grantId','revision',g->'revision','revokeEpoch',g->'revokeEpoch')
  FROM v2.run_renewal_tip(s,goal,plan_hash,approval,root_id,root_revision,root_epoch) g
  WHERE (resource_kind,action) IN (('agent','use'),('repository','dispatch'))
    AND g->>'grantId' <> root_id
    AND EXISTS (SELECT 1 FROM v2.plan_versions p
      CROSS JOIN LATERAL jsonb_array_elements(p.body->'tasks') AS plan_tasks(plan_task)
      CROSS JOIN LATERAL jsonb_array_elements(plan_task->'allowedActions') AS plan_actions(allowed_action)
      WHERE (p.scope_id,p.goal_id,p.digest,plan_task#>>'{path,taskId}')=(s,goal,plan_hash,task_id)
        AND allowed_action->'capability'=g->'capability'
        AND (allowed_action#>>'{grant,grantId}',allowed_action#>>'{grant,revision}',allowed_action#>>'{grant,revokeEpoch}')
          =(root_id,root_revision::text,root_epoch::text))
    AND v2.control_grant(s,g->>'grantId',(g->>'revision')::bigint,(g->>'revokeEpoch')::bigint,
      actor,principal,resource_kind,resource_id,action,'execution',capability,policy,NULL,NULL,NULL)
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.covered_builder_grant(text,text,text,text,text,text,bigint,bigint,text,text,text,text,text,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.covered_builder_grant(text,text,text,text,text,text,bigint,bigint,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.covered_builder_grant(text,text,text,text,text,text,bigint,bigint,text,text,text,text,text,text,text) TO v2_app,v2_owner;

-- A successor is a live grant of its own. Revoking a root must reach every grant minted
-- from it, including edges that no longer resolve through the tip.
CREATE FUNCTION v2.run_renewal_successors(s text, goal text, root_id text) RETURNS SETOF jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
  WITH RECURSIVE edges AS (
    SELECT r.successor, r.successor_revision, r.successor_epoch FROM v2.run_renewals r
    WHERE r.scope_id=s AND r.goal_id=goal AND r.predecessor=root_id AND v2.owned(s,'command')
    UNION ALL
    SELECT r.successor, r.successor_revision, r.successor_epoch FROM edges e JOIN v2.run_renewals r
      ON r.scope_id=s AND r.goal_id=goal AND r.predecessor=e.successor
  )
  SELECT jsonb_build_object('grantId',e.successor::text,'revision',e.successor_revision,'revokeEpoch',e.successor_epoch)
  FROM edges e
$$;
GRANT CREATE ON SCHEMA v2 TO v2_policy;
ALTER FUNCTION v2.run_renewal_successors(text,text,text) OWNER TO v2_policy;
REVOKE CREATE ON SCHEMA v2 FROM v2_policy;
REVOKE ALL ON FUNCTION v2.run_renewal_successors(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.run_renewal_successors(text,text,text) TO v2_app;

-- Only the pinned control login can attest that it verified the Owner proof.
CREATE FUNCTION v2.record_run_renewal(goal text, root jsonb, signed_proof jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,v2,pg_temp AS $$
DECLARE
  c jsonb := signed_proof->'claims';
  predecessor jsonb;
  successor jsonb;
BEGIN
  SELECT v2.run_renewal_tip(c->>'scopeId',goal,c->>'planDigest',c->>'approvalId',
    root->>'grantId',(root->>'revision')::bigint,(root->>'revokeEpoch')::bigint) INTO predecessor;
  successor := predecessor || (c->'successorGrantRef') ||
    jsonb_build_object('issuedAt',c->>'notBefore','expiresAt',c->>'expiresAt');
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET')
      AND v2.setting('role')='owner' AND v2.setting('channel')='cli' AND v2.owned(c->>'scopeId','command')
      AND v2.setting('environment')=c->>'environmentId' AND v2.setting('watermark')=c->>'denyWatermark'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))
      AND EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=(c->>'scopeId',goal)
        AND h.recovery_generation::text=c->>'expectedGeneration' AND 'goal-' || h.workflow_key=c->>'logicalRunId'
        AND h.admission_open AND NOT h.workflow_fenced AND h.workflow_phase='executing'
        AND h.sequence=h.workflow_sequence AND h.recovery_readback IS NULL
        AND NOT h.workflow_needs_reconciliation AND NOT h.workflow_terminal_pending FOR UPDATE)
      AND predecessor->'grantee'=c->'grantee' AND predecessor->>'policyVersion'=c->>'policyVersion'
      AND (c->>'expiresAt')::timestamptz - (c->>'notBefore')::timestamptz <= interval '24 hours'
      AND (predecessor->>'grantId',predecessor->>'revision',predecessor->>'revokeEpoch')=
        (c#>>'{predecessorGrantRef,grantId}',c#>>'{predecessorGrantRef,revision}',c#>>'{predecessorGrantRef,revokeEpoch}')
      AND predecessor->>'kind'='direct' AND predecessor#>>'{grantor,actorId}'=v2.setting('actor')
      AND predecessor#>>'{grantor,principalId}'=v2.setting('principal')
      AND (predecessor->>'expiresAt')::timestamptz<=clock_timestamp()
      AND (c->>'notBefore')::timestamptz<=clock_timestamp() AND (c->>'expiresAt')::timestamptz>clock_timestamp())
      IS NOT TRUE THEN RAISE EXCEPTION 'renewal_authority_denied' USING ERRCODE='42501'; END IF;
  PERFORM v2.store_policy_grant(v2.policy_grant_row(successor));
  INSERT INTO v2.run_renewals VALUES(c->>'environmentId',c->>'scopeId',goal,c->>'planDigest',c->>'approvalId',
    c->>'commandId',c->>'nonce',predecessor->>'grantId',(predecessor->>'revision')::bigint,
    (predecessor->>'revokeEpoch')::bigint,successor->>'grantId',(successor->>'revision')::bigint,
    (successor->>'revokeEpoch')::bigint,v2.setting('policy'),signed_proof);
END
$$;
REVOKE ALL ON FUNCTION v2.record_run_renewal(text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION v2.record_run_renewal(text,jsonb,jsonb) TO v2_app;

CREATE OR REPLACE FUNCTION v2.complete_claim(binding jsonb, expected_request v2.digest, target_action v2.digest,
  receipt_digest v2.digest, readback_digest v2.digest, approval_policy v2.id)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  target_scope text := v2.json_scope(binding#>'{path,scope}');
  target_goal v2.id := binding#>>'{path,goalId}';
  target_plan v2.id := binding#>>'{path,planId}';
  target_task v2.id := binding#>>'{path,taskId}';
  target_request v2.id := binding->>'claimRequestId';
  target_attempt v2.id := binding->>'attemptId';
  c v2.scheduler_claims%ROWTYPE;
  proof jsonb;
  receipt_ref jsonb;
BEGIN
  IF (session_user='g5_control' AND pg_has_role(session_user,'v2_runtime_admin','SET') AND v2.owned(target_scope,'dispatch')
      AND v2.setting('role')='service' AND v2.setting('channel')='worker' AND v2.setting('purpose')='execution'
      AND v2.lock_open_gate(v2.setting('watermark'),v2.setting('head'))) IS NOT TRUE THEN
    RAISE EXCEPTION 'completion_authority_denied' USING ERRCODE='42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM v2.resolve_principal('worker',v2.setting('external_digest'),target_scope) w
      WHERE (w.actor_id,w.principal_id,w.role,w.epoch::text)=
        (v2.setting('actor'),v2.setting('principal'),'service',v2.setting('epoch'))) THEN
    RAISE EXCEPTION 'completion_worker_denied' USING ERRCODE='42501';
  END IF;
  IF binding->>'version' IS DISTINCT FROM '2' OR receipt_digest IS NULL OR readback_digest IS NULL THEN
    RETURN false;
  END IF;

  -- Match the lock order used by lease and command writers, even on replay.
  PERFORM 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=(target_scope,target_goal) FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT sc.* INTO c FROM v2.scheduler_claims sc
    WHERE (sc.scope_id,sc.goal_id,sc.plan_id,sc.task_id,sc.request_id,sc.request_digest,sc.attempt_id,sc.session_id)=
      (target_scope,target_goal,target_plan,target_task,target_request,expected_request,target_attempt,v2.setting('session'))
      AND (sc.run_id,sc.lease_id,sc.lease_epoch::text,sc.worktree_id,sc.session_id,sc.plan_digest,sc.scope_epoch::text,sc.approval_id)=
        (binding#>>'{path,executionRunId}',binding->>'leaseId',binding->>'leaseEpoch',binding->>'worktreeId',
         binding->>'sessionId',binding->>'planDigest',binding->>'scopeEpoch',binding->>'approvalId')
      AND sc.disposition IN ('leased','succeeded') AND sc.verified_stop_digest IS NOT NULL
    FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  proof := jsonb_build_object('environment',v2.setting('environment'),'request',expected_request,'attempt',target_attempt,
    'action',target_action,'receipt',receipt_digest,'readback',readback_digest);
  IF c.disposition='leased' THEN
    IF approval_policy IS NULL THEN RETURN false; END IF;

    PERFORM 1 FROM v2.goal_heads h
      WHERE (h.scope_id,h.goal_id,h.plan_id,h.scope_epoch)=(c.scope_id,c.goal_id,c.plan_id,c.scope_epoch)
        AND h.intake_digest IS NULL AND h.admission_open AND h.workflow_phase='executing' AND h.sequence=h.workflow_sequence
        AND NOT h.workflow_fenced AND NOT h.workflow_needs_reconciliation AND NOT h.workflow_terminal_pending
        AND h.recovery_readback IS NULL AND COALESCE(h.workflow_resume_sequence,0)<=h.workflow_sequence
        AND NOT EXISTS (SELECT 1 FROM v2.task_fences f WHERE
          (f.scope_id,f.goal_id,f.plan_id,f.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id))
        AND NOT EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x WHERE
          (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.run_id,x.attempt_id)=
          (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.attempt_id) AND x.disposition='cancelled');
    IF NOT FOUND THEN RETURN false; END IF;

    PERFORM 1 FROM v2.goals g JOIN v2.plan_versions p USING (scope_id,goal_id)
      JOIN LATERAL (SELECT a.* FROM v2.approvals a WHERE (a.scope_id,a.goal_id,a.plan_id)=(p.scope_id,p.goal_id,p.plan_id)
        AND a.task_id IS NULL AND a.body->>'decision' IN ('approve','reject')
        ORDER BY a.decision_sequence DESC LIMIT 1) approval ON true
      WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)=(c.scope_id,c.goal_id,c.plan_id,c.plan_digest)
        AND (approval.approval_id,approval.plan_digest,approval.body->>'decision')=(c.approval_id,c.plan_digest,'approve')
        AND (approval.body#>>'{owner,actorId}',approval.body#>>'{owner,principalId}')=(g.owner_actor,g.owner_id)
        AND approval.body->>'scopeEpoch'=c.scope_epoch::text AND p.body->>'scopeEpoch'=c.scope_epoch::text
        AND approval.body->>'planRevision'=p.revision::text
        AND approval.body->>'effectiveConfigDigest'=p.body->>'effectiveConfigDigest'
        AND approval.body->>'grantSnapshotDigest'=p.body->>'grantSnapshotDigest'
        AND (approval.body->>'decidedAt')::timestamptz<=statement_timestamp()
        AND approval.body#>>'{authorization,grantId}' IS NOT NULL
        AND (v2.control_grant(c.scope_id,approval.body#>>'{authorization,grantId}',
          (approval.body#>>'{authorization,revision}')::bigint,(approval.body#>>'{authorization,revokeEpoch}')::bigint,
          g.owner_actor,g.owner_id,'approval',c.plan_id,'approve','owner-review',p.body->>'approvalCapabilityId',
          approval_policy,c.goal_id,c.plan_id,NULL)
          OR v2.covered_approval_grant(c.scope_id,c.goal_id,c.plan_digest,c.approval_id,
            approval.body#>>'{authorization,grantId}',(approval.body#>>'{authorization,revision}')::bigint,
            (approval.body#>>'{authorization,revokeEpoch}')::bigint,g.owner_actor,g.owner_id,c.plan_id,
            p.body->>'approvalCapabilityId',approval_policy))
        AND NOT EXISTS (
          SELECT 1 FROM jsonb_array_elements(p.body->'tasks') AS plan_tasks(plan_task)
          CROSS JOIN LATERAL jsonb_array_elements(plan_task->'allowedActions') AS plan_actions(allowed_action)
          CROSS JOIN LATERAL (SELECT allowed_action->'grant' AS ref, allowed_action->'capability' AS cap) b
          WHERE plan_task#>>'{path,taskId}'=c.task_id AND b.cap->>'purpose'='execution'
            AND (b.cap#>>'{resource,kind}',b.cap->>'action') IN (('agent','use'),('repository','dispatch'))
            AND NOT COALESCE(v2.control_grant(c.scope_id,b.ref->>'grantId',(b.ref->>'revision')::bigint,
              (b.ref->>'revokeEpoch')::bigint,v2.setting('actor'),v2.setting('principal'),b.cap#>>'{resource,kind}',
              b.cap#>>'{resource,resourceId}',b.cap->>'action','execution',b.cap->>'capabilityId',NULL,NULL,NULL,NULL),false)
            AND v2.covered_builder_grant(c.scope_id,c.goal_id,c.plan_digest,c.approval_id,c.task_id,
              b.ref->>'grantId',(b.ref->>'revision')::bigint,(b.ref->>'revokeEpoch')::bigint,
              v2.setting('actor'),v2.setting('principal'),b.cap#>>'{resource,kind}',b.cap#>>'{resource,resourceId}',
              b.cap->>'action',b.cap->>'capabilityId') IS NULL)
        AND (SELECT a.body->>'decision' FROM v2.approvals a
          WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
            AND a.body->>'decision' IN ('approve','reject') ORDER BY a.decision_sequence DESC LIMIT 1) IS DISTINCT FROM 'reject';
    IF NOT FOUND THEN RETURN false; END IF;
  END IF;

  -- Freeze the released lease and its delivery set before verifying the receipt.
  PERFORM 1 FROM v2.leases l WHERE
    (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.worktree_id,l.scope_epoch,l.launch_intent)=
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch,c.worktree_id,c.scope_epoch,c.attempt_id)
    AND (l.body#>>'{holder,actorId}',l.body#>>'{holder,principalId}')=(v2.setting('actor'),v2.setting('principal'))
    AND l.state='released' AND l.launch_started FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  -- Receipt inserts take a foreign-key lock on the delivery. Acquire the
  -- conflicting lock before reading the latest sequence in a fresh snapshot.
  PERFORM 1 FROM v2.delivery_attempts d WHERE
    (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)=
    (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,target_action,c.attempt_id) FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT jsonb_build_object('evidenceId',latest.evidence_id,'revision',latest.evidence_revision,'digest',latest.evidence_digest)
    INTO receipt_ref FROM v2.delivery_attempts d
    JOIN v2.g5_publish_dispatches m USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
    JOIN LATERAL (SELECT r.status,r.evidence_id,r.evidence_revision,r.evidence_digest FROM v2.effect_receipts r WHERE
      (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
      (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1) latest ON true
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.lease_id,d.lease_epoch,d.attempt_id,d.action_id)=
      (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch,c.attempt_id,target_action)
      AND d.g5_publish_fenced AND d.body->>'kind'='g5_publish'
      AND NOT EXISTS (SELECT 1 FROM v2.delivery_attempts other
        WHERE (other.scope_id,other.goal_id,other.plan_id,other.task_id,other.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
          AND (other.action_id,other.attempt_id)<>(d.action_id,d.attempt_id))
      AND latest.status='confirmed' AND latest.evidence_digest=receipt_digest;
  IF NOT FOUND THEN RETURN false; END IF;

  IF NOT EXISTS (SELECT 1 FROM v2.g5_readback_attestations a
      WHERE (a.proof_version,a.environment_id,a.scope_id,a.request_id,a.request_digest,
             a.attempt_id,a.action_id,a.receipt_digest,a.readback_digest)=
            (1,v2.setting('environment'),c.scope_id,c.request_id,c.request_digest,
             c.attempt_id,target_action,complete_claim.receipt_digest,complete_claim.readback_digest)) THEN
    RETURN false;
  END IF;
  IF c.disposition='succeeded' THEN
    RETURN c.completion=proof AND EXISTS (SELECT 1 FROM v2.executions e
      WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
        AND e.body->>'state'='succeeded' AND e.body->>'invocationId'=binding->>'invocationId'
        AND e.exit_receipt=receipt_ref);
  END IF;

  UPDATE v2.executions e SET body=jsonb_set(body,'{state}','"verifying"')
    WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
      AND e.body->>'state'='running' AND e.body->>'planDigest'=c.plan_digest AND e.body->>'scopeEpoch'=c.scope_epoch::text
      AND e.body->>'invocationId'=binding->>'invocationId' AND e.body->>'sessionId'=c.session_id AND e.body->>'leaseEpoch'=c.lease_epoch::text
      AND e.body#>>'{isolation,leaseId}'=c.lease_id AND e.body#>>'{isolation,worktreeId}'=c.worktree_id;
  IF NOT FOUND THEN RETURN false; END IF;
  UPDATE v2.executions e SET body=jsonb_set(body,'{state}','"succeeded"'),exit_receipt=receipt_ref
    WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id)
      AND e.body->>'state'='verifying';
  IF NOT FOUND THEN RAISE EXCEPTION 'completion_execution_lost'; END IF;
  UPDATE v2.scheduler_claims SET disposition='succeeded',completion=proof
    WHERE (scope_id,request_id)=(c.scope_id,c.request_id) AND disposition='leased';
  IF NOT FOUND THEN RAISE EXCEPTION 'completion_claim_lost'; END IF;
  RETURN true;
END
$$;
